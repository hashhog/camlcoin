(* Peer discovery and connection pool management using Lwt *)

let log_src = Logs.Src.create "NET" ~doc:"P2P networking"
module Log = (val Logs.src_log log_src : Logs.LOG)

(* Source of peer address discovery *)
type addr_source =
  | Dns       (* From DNS seed resolution *)
  | Addr      (* From addr message from peer *)
  | Manual    (* Manually added by user *)
  | FixedSeed (* From the curated fixed-IP last-resort fallback *)

(* Address table status (for eclipse protection bucketing) *)
type addr_table_status =
  | InNew of int    (* In new table, bucket index *)
  | InTried of int  (* In tried table, bucket index *)
  | NotInTable      (* Not yet in any table *)

(* Information about a known peer address *)
type peer_info = {
  address : string;
  port : int;
  services : int64;
  last_connected : float;
  last_attempt : float;
  failures : int;
  banned_until : float;
  source : addr_source;
  table_status : addr_table_status;  (* Which bucket table this address is in *)
  last_success : float;              (* Last successful outbound connection *)
}

(* Peer manager configuration *)
type config = {
  max_outbound : int;    (* Max outbound connections, default 8 *)
  max_inbound : int;     (* Max inbound connections, default 117 *)
  retry_delay : float;   (* Seconds between retry attempts, default 60 *)
  max_failures : int;    (* Max failures before deprioritizing, default 5 *)
  ban_duration : float;  (* Default ban duration in seconds *)
  ping_interval : float; (* Seconds between pings *)
  dead_timeout : float;  (* Seconds before peer considered dead *)
  chain_sync_timeout : float; (* Unused since the duplicate behind-tip eviction was dropped; kept for config compatibility *)
  max_block_relay_only_anchors : int; (* Max anchor connections to persist, default 2 *)
  max_block_relay_only : int; (* Max dedicated block-relay-only outbound connections, default 2 *)
  proxy_config : P2p.proxy_config;
    (* Outbound proxy / overlay routing.  When this is the default
       (all NoProxy, cjdns_reachable=false) every outbound dial is a
       direct TCP connect on the clearnet — the legacy behaviour.
       The CLI plumbing in [bin/main.ml] turns this into a
       fully-populated record from --proxy / --onion / --i2psam /
       --cjdnsreachable.  The 3 outbound call-sites
       ([add_peer], [force_add_peer], [add_block_relay_peer]) pass
       this into [Peer.connect_outbound_negotiated], which in turn
       routes the dial through [P2p.connect_with_proxy] when a
       non-default value is in play.  Closes W117 BUG-2 (FIX-56). *)
  dns_seed : bool;
    (* Mirrors Bitcoin Core's -dnsseed (init.cpp DEFAULT_DNSSEED=true).
       When [false] (set by --nodnsseed / --dnsseed=0), [start] skips
       [resolve_dns_seeds] entirely.  Independent of --connect: -connect
       implies dns_seed=false in Core, but -nodnsseed alone suppresses
       only DNS while leaving addrman / fallback outbound dialing on. *)
}

let default_config : config = {
  max_outbound = 8;
  max_inbound = 117;
  retry_delay = 60.0;
  max_failures = 5;
  ban_duration = 86400.0;  (* 24 hours *)
  ping_interval = 120.0;   (* 2 minutes *)
  dead_timeout = 600.0;    (* 10 minutes *)
  chain_sync_timeout = 1200.0; (* 20 minutes *)
  max_block_relay_only_anchors = 2; (* BIP 155: 2 block-relay-only anchors *)
  max_block_relay_only = 2; (* 2 dedicated block-relay-only outbound connections *)
  proxy_config = P2p.default_proxy_config;
  dns_seed = true;           (* Core DEFAULT_DNSSEED; --nodnsseed flips to false *)
}

(* ========== Stale peer eviction constants ========== *)
(* Reference: Bitcoin Core net_processing.cpp ConsiderEviction() *)

module Stale = struct
  (** Headers timeout: 20 minutes without header from peer behind our tip *)
  let headers_timeout = 1200.0

  (** Headers response time: 2 minutes to respond to getheaders challenge *)
  let headers_response_time = 120.0

  (** Block stalling: 2 seconds per assigned block minimum *)
  let block_stalling_timeout = 2.0

  (** Block stalling absolute max: 10 minutes before disconnect *)
  let block_stalling_max = 600.0

  (** Ping timeout: 20 minutes without pong response *)
  let ping_timeout = 1200.0

  (** Stale check interval: run periodic check every 45 seconds *)
  let stale_check_interval = 45.0
end

(** Chain sync state for tracking headers timeout challenge *)
type chain_sync_state =
  | ChainSynced                     (** Peer is caught up or recently sent headers *)
  | ChainWaitingForHeaders of {
      timeout : float;              (** Absolute deadline for getheaders response *)
      sent_getheaders : bool;       (** Whether we've sent the getheaders challenge *)
    }

(** Block download stalling state per peer *)
type block_stall_state = {
  mutable blocks_in_flight : int;   (** Number of blocks assigned to download *)
  mutable stalling_since : float option; (** When stalling started, if any *)
  mutable last_block_time : float;  (** Last time we received a block from this peer *)
}

(** Per-peer stale tracking state *)
type stale_peer_state = {
  mutable chain_sync : chain_sync_state;
  mutable last_header_time : float;
  block_stall : block_stall_state;
  mutable last_ping_nonce : int64 option;
  mutable last_ping_sent : float;
  mutable last_pong_received : float;
}

(** Create initial stale state for a new peer *)
let create_stale_state () : stale_peer_state =
  let now = Unix.gettimeofday () in
  {
    chain_sync = ChainSynced;
    last_header_time = now;
    block_stall = {
      blocks_in_flight = 0;
      stalling_since = None;
      last_block_time = now;
    };
    last_ping_nonce = None;
    last_ping_sent = now;
    last_pong_received = now;
  }

(** Stale peer disconnect reasons *)
module StaleReason = struct
  let headers_timeout = "headers sync timeout (no response to getheaders challenge)"
  let block_stalling = "block download stalling (10 minutes without progress)"
  let ping_timeout = "ping timeout (20 minutes without pong)"
end

(* Eclipse attack protection constants (from Bitcoin Core addrman_impl.h) *)
let new_bucket_count = 1024        (* 2^10 = 1024 "new" buckets *)
let tried_bucket_count = 256       (* 2^8 = 256 "tried" buckets *)
let bucket_size = 64               (* Max entries per bucket *)
let new_buckets_per_address = 8    (* Max times addr can appear in new table *)

(* Eviction protection constants (from Bitcoin Core eviction.cpp) *)
let protect_by_netgroup = 4        (* Protect 4 peers by distinct netgroup *)
let protect_by_ping = 8            (* Protect 8 peers by lowest ping *)
let protect_by_tx_time = 4         (* Protect 4 peers by recent tx relay *)
let protect_by_block_relay = 8     (* Protect up to 8 block-relay-only peers *)
let protect_by_block_time = 4      (* Protect 4 peers by recent block relay *)

(* Hardcoded fallback peers for testnet4 (DNS seeds are unreliable) *)
let testnet_fallback_peers : (string * int) list = [
  ("seed.testnet.bitcoin.sprovoost.nl", 18333);
  ("testnet-seed.bitcoin.jonasschnelli.ch", 18333);
]

(* Hardcoded fallback peers for mainnet *)
let mainnet_fallback_peers : (string * int) list = [
  ("seed.bitcoin.sipa.be", 8333);
  ("dnsseed.bluematt.me", 8333);
  ("seed.bitcoin.jonasschnelli.ch", 8333);
]

(* Misbehavior handler callback: peer_id -> score -> reason -> unit Lwt.t
   Higher-level code (e.g. sync.ml) calls this to report misbehavior. *)
type misbehavior_handler = int -> int -> string -> unit Lwt.t

(* Eviction candidate info for multi-criteria eviction algorithm *)
type eviction_candidate = {
  ec_peer : Peer.peer;
  ec_connected : float;          (* Connection timestamp *)
  ec_min_ping : float;           (* Minimum ping latency *)
  ec_last_block_time : float;    (* Last block received timestamp *)
  ec_last_tx_time : float;       (* Last tx received timestamp *)
  ec_keyed_netgroup : int;       (* Hashed /16 netgroup *)
  ec_relay_txs : bool;           (* Whether this peer relays txs *)
  ec_prefer_evict : bool;        (* Flagged for eviction preference *)
}

(* Anchor connection info for persistence across restarts *)
type anchor_info = {
  anchor_addr : string;
  anchor_port : int;
  anchor_services : int64;
}

(* Kind of in-flight outbound dial tracked in [outbound_dialing]. *)
type outbound_dial_kind =
  | DialFullRelay
  | DialBlockRelay
  | DialManual

(* One row of our own address table (Core net.cpp mapLocalHost /
   LocalServiceInfo).  [la_ip] is the 16-byte wire form (IPv4-mapped for
   IPv4) and is also the table key: like Core, keyed by IP only.  A manual
   (--externalip) entry scores LOCAL_MANUAL; a discovered entry scores the
   number of DISTINCT peer netgroups that reported it ([la_confirmers]), so
   one peer — or one /16 — cannot talk us into advertising an address. *)
type local_addr_entry = {
  la_ip : string;
  mutable la_port : int;
  mutable la_manual : bool;
  la_confirmers : (string, unit) Hashtbl.t;
  mutable la_last_seen : float;
}

(* Peer manager state *)
type t = {
  network : Consensus.network_config;
  config : config;
  mutable peers : Peer.peer list;
  known_addrs : (string, peer_info) Hashtbl.t;
  mutable next_peer_id : int;
  mutable our_height : int32;
  mutable header_height : int32;             (* best-header height; VERSION liars are scored against this, not our_height *)
  mutable running : bool;
  mutable listeners : (P2p.message_payload -> Peer.peer -> unit Lwt.t) list;
  mutable peer_removed_hooks : (int -> unit) list;  (* run by [remove_peer] *)
  mutable listener_fd : Lwt_unix.file_descr option;  (* TCP listen socket *)
  mutable last_tip_update : float;           (* Timestamp of last chain tip update *)
  stale_tip_check_interval : float;          (* Default 1800.0 = 30 minutes — peer-eviction threshold *)
  tip_poll_interval : float;                 (* Default 120.0 = 2 minutes — proactive getheaders poll *)
  addr_rate : (string, int * float) Hashtbl.t;  (* Per-peer addr rate limiting: (count, window_start) *)
  mutable listen_addr : string option;           (* Our own listening address, if known *)
  chain_sync_behind_since : (int, float) Hashtbl.t; (* peer_id -> timestamp when first noticed behind *)
  mutable db : Storage.ChainDB.t option;            (* Chain database for building locators *)
  mutable locator_builder : (unit -> Types.hash256 list) option;
    (* Production getheaders locator: Sync.build_locator (GetLocator on
       pindexBestHeader). When None, fall back to the height-index walk
       (tests / before cli wires the chain). *)
  (* Eclipse protection: address bucketing *)
  mutable bucket_key : string;                    (* Random key for bucket hashing *)
  new_table : (int, string list) Hashtbl.t;       (* New address buckets: bucket_id -> addresses *)
  tried_table : (int, string list) Hashtbl.t;     (* Tried address buckets: bucket_id -> addresses *)
  mutable anchors : anchor_info list;             (* Block-relay-only anchor connections *)
  (* Per-peer tracking for eviction *)
  peer_last_tx_time : (int, float) Hashtbl.t;     (* peer_id -> last tx received time *)
  peer_last_block_time : (int, float) Hashtbl.t;  (* peer_id -> last block received time *)
  peer_connected_time : (int, float) Hashtbl.t;   (* peer_id -> connection timestamp *)
  outbound_netgroups : (string, bool) Hashtbl.t;  (* Netgroups of outbound connections *)
  (* Stale peer eviction state *)
  stale_state : (int, stale_peer_state) Hashtbl.t;  (* peer_id -> stale tracking state *)
  mutable stale_check_running : bool;               (* Whether the 45s check timer is running *)
  mutable header_sync_active : bool;                (* Suppress stale getheaders during header sync *)
  (* Mempool for feefilter (BIP-133) *)
  mutable mempool : Mempool.mempool option;         (* Mempool for min_relay_fee *)
  (* BIP 152: High-bandwidth compact block relay (up to 3 peers) *)
  mutable hb_compact_peers : int list;              (* Peer IDs designated for HB compact relay *)
  (* Callback to start the message loop for a newly-connected peer.
     Filled in by [start] once [peer_message_loop] is defined. *)
  mutable start_msg_loop : (Peer.peer -> unit);
  (* ASMap support: IP-to-ASN mapping for eclipse-resistant bucketing *)
  net_group_manager : Asmap.net_group_manager;
  (* --connect peer pinning (Bitcoin Core -connect semantics).  When
     non-empty the node connects to ONLY these (addr, port) peers:
     [start] skips DNS-seed resolution AND the addrman/fallback bootstrap,
     and [maintain_connections] does NOT fill outbound slots from addrman —
     it only re-dials these pinned peers when they drop.  Empty = legacy
     auto-discovery behaviour. *)
  mutable connect_peers : (string * int) list;
  (* Fixed-seed last-resort fallback (Core net.cpp ThreadOpenConnections
     add_fixed_seeds).  [fixed_seeds_added] is the one-shot guard — once the
     curated IPs have been injected it stays true so later ticks are no-ops.
     [start_ts] anchors the 60s grace window that gives DNS / -addnode /
     -seednode time to populate the book before we fall back. *)
  mutable fixed_seeds_added : bool;
  mutable start_ts : float;
  (* P2P anti-eclipse: feeler + getaddr anti-DoS guards (Core net.cpp
     ThreadOpenConnections FEELER branch + net_processing.cpp getaddr guards).
     [last_feeler] is the wall-clock time the last feeler probe was opened
     (FEELER_INTERVAL = 120s gate); [feeler_in_flight] counts feelers currently
     connecting/handshaking so we never exceed MAX_FEELER_CONNECTIONS = 1.
     [getaddr_recvd] is the per-peer one-shot guard (Core m_getaddr_recvd):
     only the FIRST getaddr per connection is answered.  [addr_token] is the
     per-peer inbound-addr token bucket (Core m_addr_token_bucket /
     m_addr_token_timestamp): (bucket, last_refill_time). *)
  mutable last_feeler : float;
  mutable feeler_in_flight : int;
  getaddr_recvd : (int, bool) Hashtbl.t;
  addr_token : (int, float * float) Hashtbl.t;
  (* The addnode-managed list of persistent peer node strings, keyed by the
     exact string the operator supplied. Mirrors Bitcoin Core's
     [CConnman::m_added_node_params] (src/net.cpp): membership is what
     addnode "add"/"remove" toggle, and the list's contents — not the live
     connection state — decide whether a duplicate add (-> -23) or a stale
     remove (-> -24) is an error. Distinct from [known_addrs] (which also
     holds gossiped/seed addresses); only operator-pinned entries live here. *)
  mutable added_nodes : string list;
  (* Node-global "P2P network active" flag (Core CConnman.fNetworkActive,
     net.h:1592 default true / SetNetworkActive net.cpp:3361).  Toggled by the
     [setnetworkactive] RPC and surfaced read-only as [networkactive] in
     getnetworkinfo (net.cpp:709).  When false we suppress NEW connection
     establishment ONLY — existing peers are NOT force-dropped (Core's
     contract): (a) inbound accepts are refused (net.cpp:1786,
     [accept_inbound]); (b) the outbound auto-dial refill AND the pinned
     --connect re-dial loop are skipped (net.cpp:2351/3022/3219,
     [maintain_connections]); (c) DNS / fixed-seed re-seeding and the feeler
     probe are held off ([maybe_add_fixed_seeds] / [maybe_open_feeler]).
     Health / dead-peer / stale-tip / eviction sweeps keep running.  Not
     persisted; resets to enabled on restart. *)
  mutable network_active : bool;
  (* Inbound sockets accepted but still in the v1/v2 handshake (not yet in
     [peers]).  Core creates the CNode at accept, so a handshaking socket
     already counts against m_max_inbound (net.cpp AcceptConnection);
     [accept_inbound] counts these next to the finished inbound peers. *)
  mutable inbound_pending : int;
  (* Node-global cumulative P2P byte totals across ALL connections,
     including peers that have since disconnected (Core CConnman
     m_total_bytes_recv / m_total_bytes_sent, surfaced by getnettotals via
     GetTotalBytesRecv/Sent — net.cpp:3300).  Per-peer counters live on each
     [Peer.peer] and vanish when [remove_peer] drops the peer from [peers];
     these two accumulate a departing peer's final counts at disconnect so the
     global totals are monotonic.  [get_total_bytes] returns these PLUS the
     live peers' current counts.  Not persisted; resets on restart (Core's
     totals are also process-lifetime, not persisted). *)
  mutable disconnected_bytes_recv : int;
  mutable disconnected_bytes_sent : int;
  (* ---- Self-address advertisement (Core mapLocalHost / MaybeSendAddr) ----
     [local_addrs]: our own addresses, from --externalip and discovery.
     [listen_port]: the port we accept P2P connections on (Core
     GetListenPort); 0 = not listening, which disables advertisement exactly
     like Core's fListen=false.  Set by [start_listener].
     [discover]: Core -discover — learn our address from what outbound peers
     report in VERSION addr_recv.  Default on; cli turns it off when
     --externalip is given unless --discover was passed explicitly.
     [is_ibd]: our address is not advertised during initial block download
     (Core MaybeSendAddr); wired from cli to the node's IBD predicate.
     [next_local_addr_send]: per-peer next self-announcement time (Core
     Peer::m_next_local_addr_send); absent = not yet sent on this link. *)
  local_addrs : (string, local_addr_entry) Hashtbl.t;
  mutable listen_port : int;
  mutable discover : bool;
  mutable is_ibd : unit -> bool;
  next_local_addr_send : (int, float) Hashtbl.t;
  (* In-flight outbound dials (addr, port) -> dial kind so concurrent full-relay,
     block-relay, and manual outbound dials never double-dial the same endpoint
     or starve another pool's parallel dial cap. *)
  outbound_dialing : (string * int, outbound_dial_kind) Hashtbl.t;
  (* Interruptible sleep wakener for [maintain_connections], signalled when an
     outbound full-relay peer drops or on [stop]. *)
  mutable refill_wakeup : unit Lwt.u option;
  (* Callback wired by [maintain_connections]/[start] to launch immediate
     outbound replacement dials from [remove_peer]. *)
  mutable trigger_refill : unit -> unit;
}

(* Generate a 256-bit eclipse-protection bucket key from /dev/urandom.
   Bitcoin Core uses FastRandomContext::rand256() which sources from
   GetStrongRandBytes() -> /dev/urandom.  We mirror that here: the key
   must be unpredictable so an attacker cannot pre-compute which bucket
   any address will land in and manufacture an eclipse-attack addr set.
   Never fall back to OCaml Random (Mersenne Twister / clock-seeded). *)
let generate_bucket_key () : string =
  let ic = open_in_bin "/dev/urandom" in
  Fun.protect ~finally:(fun () -> close_in_noerr ic)
    (fun () -> really_input_string ic 32)

(* Create a new peer manager *)
let create ?(config = default_config) ?(asmap : bytes option = None) (network : Consensus.network_config) : t =
  { network;
    config;
    peers = [];
    known_addrs = Hashtbl.create 1000;
    next_peer_id = 0;
    our_height = 0l;
    header_height = 0l;
    running = false;
    listeners = [];
    peer_removed_hooks = [];
    listener_fd = None;
    last_tip_update = Unix.gettimeofday ();
    stale_tip_check_interval = 1800.0;
    tip_poll_interval = 120.0;
    addr_rate = Hashtbl.create 256;
    listen_addr = None;
    chain_sync_behind_since = Hashtbl.create 16;
    db = None;
    locator_builder = None;
    bucket_key = generate_bucket_key ();
    new_table = Hashtbl.create new_bucket_count;
    tried_table = Hashtbl.create tried_bucket_count;
    anchors = [];
    peer_last_tx_time = Hashtbl.create 64;
    peer_last_block_time = Hashtbl.create 64;
    peer_connected_time = Hashtbl.create 64;
    outbound_netgroups = Hashtbl.create 16;
    stale_state = Hashtbl.create 64;
    stale_check_running = false;
    header_sync_active = false;
    start_msg_loop = (fun _peer -> ());
    mempool = None;
    hb_compact_peers = [];
    net_group_manager = Asmap.create_net_group_manager asmap;
    connect_peers = [];
    fixed_seeds_added = false;
    start_ts = Unix.gettimeofday ();
    last_feeler = 0.0;
    feeler_in_flight = 0;
    getaddr_recvd = Hashtbl.create 64;
    addr_token = Hashtbl.create 64;
    added_nodes = [];
    network_active = true;
    inbound_pending = 0;
    disconnected_bytes_recv = 0;
    disconnected_bytes_sent = 0;
    local_addrs = Hashtbl.create 8;
    listen_port = 0;
    discover = true;
    is_ibd = (fun () -> false);
    next_local_addr_send = Hashtbl.create 64;
    outbound_dialing = Hashtbl.create 16;
    refill_wakeup = None;
    trigger_refill = (fun () -> ());
  }

(* Wake [maintain_connections] early if it is currently sleeping. *)
let wake_maintain (pm : t) : unit =
  match pm.refill_wakeup with
  | Some u ->
    pm.refill_wakeup <- None;
    Lwt.wakeup_later u ()
  | None -> ()

(* Sleep up to [delay] seconds, returning early if [wake_maintain] fires. *)
let sleep_interruptible (pm : t) (delay : float) : unit Lwt.t =
  let waiter, wakener = Lwt.wait () in
  pm.refill_wakeup <- Some wakener;
  Lwt.finalize
    (fun () -> Lwt.pick [ Lwt_unix.sleep delay; waiter ])
    (fun () ->
      (match pm.refill_wakeup with
       | Some u when u == wakener -> pm.refill_wakeup <- None
       | _ -> ());
      Lwt.return_unit)

(* Pin the node to a fixed set of --connect peers (Bitcoin Core -connect).
   Call BEFORE [start].  Once set (non-empty), [start] skips DNS seeds +
   addrman/fallback bootstrap, and [maintain_connections] only re-dials
   these peers — never auto-fills outbound slots from addrman. *)
let set_connect_peers (pm : t) (peers : (string * int) list) : unit =
  pm.connect_peers <- peers

(* True when the node is pinned to a fixed --connect peer set. *)
let connect_only (pm : t) : bool =
  pm.connect_peers <> []

(* Read the node-global P2P-active flag (Core CConnman::GetNetworkActive,
   net.h:1164).  Surfaced read-only as [networkactive] in getnetworkinfo. *)
let get_network_active (pm : t) : bool =
  pm.network_active

(* Enable/disable all NEW P2P network activity (Core
   CConnman::SetNetworkActive, net.cpp:3361).  Idempotent: when the flag
   already equals [state] this logs and early-returns the current value, no
   notification (Core's fNetworkActive == active early-return).  Otherwise it
   flips the flag.  Does NOT disconnect existing/established peers — only
   suppresses establishing NEW connections (inbound accept, outbound auto-dial
   refill, --connect re-dial, DNS / fixed-seed re-seed, feeler).  Returns the
   read-back value (Core returns GetNetworkActive(), which absent a race equals
   [state]).  Not persisted; resets to enabled on restart. *)
let set_network_active (pm : t) (state : bool) : bool =
  if pm.network_active = state then begin
    Log.info (fun m -> m "SetNetworkActive: %b (unchanged)" state);
    pm.network_active
  end else begin
    pm.network_active <- state;
    Log.info (fun m -> m "SetNetworkActive: %b" state);
    pm.network_active
  end

(* Set the mempool reference for feefilter (BIP-133) *)
let set_mempool (pm : t) (mp : Mempool.mempool) : unit =
  pm.mempool <- Some mp

(* Update our known blockchain height *)
let set_height (pm : t) (height : int32) : unit =
  pm.our_height <- height

(* Best-header height. Distinct from [our_height] (validated block tip).
   Stale-tip "is this peer ahead?" must compare VERSION start_height to
   THIS, not the block tip: a 128-header gap with block tip 967188 made
   every peer reporting 967316 look 128 blocks ahead, and VERSION liars
   at 972471 looked 5k ahead. *)
let set_header_height (pm : t) (height : int32) : unit =
  pm.header_height <- height

let get_header_height (pm : t) : int32 =
  pm.header_height

(* One difficulty period (~2 weeks). A VERSION start_height more than this
   above any header we have accepted is a liar, not a better tip. Live
   2026-09-16: peer reports 972471 vs header tip 967316 (Δ 5155). *)
let max_plausible_version_lead = 2016

let version_height_is_plausible ~(our_header_height : int) (peer_best : int32) : bool =
  (* VERSION start_height is not the network tip. A peer reporting more
     than one difficulty period above any header we have accepted is a
     liar (live: 972471 vs headers 967316). *)
  Int32.to_int peer_best - our_header_height <= max_plausible_version_lead

(* Rotate the longest-behind peer when the tip has been stale for 2× the
   30-min eviction interval — but NEVER while catching up a header-ahead
   gap. Rotation there kills in-flight getdata (22 h freeze at 967188). *)
let should_rotate_stale_peer
    ~(header_height : int) ~(block_height : int)
    ~(time_since_update : float) ~(stale_tip_check_interval : float)
    ~(has_plausibly_ahead_peer : bool) : bool =
  has_plausibly_ahead_peer
  && header_height <= block_height
  && time_since_update > 2.0 *. stale_tip_check_interval

let set_db (pm : t) (db : Storage.ChainDB.t) : unit =
  pm.db <- Some db

let set_locator_builder (pm : t) (f : unit -> Types.hash256 list) : unit =
  pm.locator_builder <- Some f

(* VERSION start_height is a hint, not the peer's chain. A headers batch
   is ground truth: always take the observed height, even when it is
   LOWER than VERSION (live: 972515 liar vs a 2000-known batch at
   height ~2000). *)
let best_height_after_headers ~version_height:_ ~observed_height = observed_height

(* Get current blockchain height *)
let get_height (pm : t) : int32 =
  pm.our_height

let set_header_sync_active (pm : t) (active : bool) : unit =
  pm.header_sync_active <- active

(* Notify that the chain tip has been updated *)
let notify_tip_updated (pm : t) : unit =
  pm.last_tip_update <- Unix.gettimeofday ()

(* Add a message listener *)
let add_listener (pm : t) (listener : P2p.message_payload -> Peer.peer -> unit Lwt.t) : unit =
  pm.listeners <- listener :: pm.listeners

(* Run [hook peer_id] whenever [remove_peer] drops a peer, so per-peer state
   kept outside this module (BIP 152 partial blocks) goes with it. *)
let add_peer_removed_hook (pm : t) (hook : int -> unit) : unit =
  pm.peer_removed_hooks <- hook :: pm.peer_removed_hooks

(* Get all connected peers in Ready state *)
let get_ready_peers (pm : t) : Peer.peer list =
  List.filter (fun p -> p.Peer.state = Peer.Ready) pm.peers

(* Get peer count *)
let peer_count (pm : t) : int =
  List.length pm.peers

(* Get ready peer count *)
let ready_peer_count (pm : t) : int =
  List.length (get_ready_peers pm)

(* Count FULL-RELAY outbound peers.  Block-relay-only peers are a separate
   budget (Core net.h MAX_OUTBOUND_FULL_RELAY_CONNECTIONS = 8,
   MAX_BLOCK_RELAY_ONLY_CONNECTIONS = 2, counted independently in
   ThreadOpenConnections).  Counting them here made the 2 block-relay slots
   eat 2 of the 8 full-relay slots, so mainnet held 6 full-relay + 2 BRO. *)
let outbound_peer_count (pm : t) : int =
  List.length (List.filter (fun p ->
    p.Peer.direction = Peer.Outbound && not p.Peer.block_relay_only) pm.peers)

(* getpeerinfo connection_type (Core ConnectionTypeAsString). *)
let connection_type_of_peer (p : Peer.peer) : string =
  if p.Peer.direction = Peer.Inbound then "inbound"
  else if p.Peer.block_relay_only then "block-relay-only"
  else "outbound-full-relay"

(* Count inbound peers *)
let inbound_peer_count (pm : t) : int =
  List.length (List.filter (fun p ->
    p.Peer.direction = Peer.Inbound) pm.peers)

(* Global cap on inbound sockets still in the handshake, whatever
   --maxinbound says.  Each one is an fd held for up to the 60 s handshake
   timeout before it has proved anything, so a large --maxinbound must not
   turn into that many idle sockets. *)
let max_pending_inbound = 64

(* Inbound slots in use for the accept check: finished inbound peers plus
   sockets still handshaking. *)
let inbound_slots_used (pm : t) : int =
  inbound_peer_count pm + pm.inbound_pending

(* Count block-relay-only outbound peers *)
let block_relay_only_count (pm : t) : int =
  List.length (List.filter (fun p ->
    p.Peer.direction = Peer.Outbound && p.Peer.block_relay_only
  ) pm.peers)

(* Extract /16 netgroup from an IPv4 address string *)
let netgroup_of addr =
  match String.split_on_char '.' addr with
  | a :: b :: _ -> a ^ "." ^ b
  | _ -> addr

(* Determine whether an IPv4 address string is publicly routable.
   Mirrors Bitcoin Core CNetAddr::IsRoutable() / IsLocal() / IsRFC1918() etc.
   from src/netaddress.cpp.  Returns false for:
     - RFC 1918  private ranges:  10/8, 192.168/16, 172.16-31/12
     - RFC 3927  link-local:      169.254/16
     - RFC 2544  benchmarking:    198.18-19/15
     - RFC 6598  shared address:  100.64-127/10
     - RFC 5737  documentation:   192.0.2/24, 198.51.100/24, 203.0.113/24
     - loopback / local:          127/8, 0/8
   Any address that cannot be parsed as dotted-decimal IPv4 is also
   considered non-routable.  IPv6 addresses are not handled here and
   are currently passed through as-is (conservative: treat as routable). *)
let is_routable (addr : string) : bool =
  match String.split_on_char '.' addr with
  | [a_s; b_s; c_s; _d_s] ->
    (match
       (int_of_string_opt a_s,
        int_of_string_opt b_s,
        int_of_string_opt c_s)
     with
     | Some a, Some b, Some c ->
       (* Loopback / unspecified: 127.0.0.0/8 and 0.0.0.0/8 *)
       if a = 127 || a = 0 then false
       (* RFC 1918: 10.0.0.0/8 *)
       else if a = 10 then false
       (* RFC 1918: 192.168.0.0/16 *)
       else if a = 192 && b = 168 then false
       (* RFC 1918: 172.16.0.0/12 *)
       else if a = 172 && b >= 16 && b <= 31 then false
       (* RFC 3927: 169.254.0.0/16 link-local *)
       else if a = 169 && b = 254 then false
       (* RFC 2544: 198.18.0.0/15 benchmarking *)
       else if a = 198 && (b = 18 || b = 19) then false
       (* RFC 6598: 100.64.0.0/10 shared address space *)
       else if a = 100 && b >= 64 && b <= 127 then false
       (* RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 documentation *)
       else if a = 192 && b = 0 && c = 2 then false
       else if a = 198 && b = 51 && c = 100 then false
       else if a = 203 && b = 0 && c = 113 then false
       else true
     | _ -> false (* unparseable octet — not a valid IPv4 *))
  | _ ->
    (* Not dotted-quad — could be IPv6 or hostname; treat as routable
       so we do not accidentally drop Tor/I2P/CJDNS addresses that
       currently arrive as raw strings in this codebase. *)
    true

(* True iff [addr] is a numeric IP *literal* (a resolved address), as opposed
   to a DNS-seed hostname placeholder ("seed.bitcoin.sipa.be") that the
   hostname-fallback bootstrap parks in [known_addrs] before resolution.

   Core never stores unresolved hostnames in addrman — ThreadDNSAddressSeed
   resolves them to IPs first — so its "addrman empty for a reachable network"
   check (GetReachableEmptyNetworks → addrman.Size) genuinely counts only
   resolved IP entries.  This impl, by contrast, admits hostnames into
   [known_addrs] via [add_known_addr] (is_routable returns true for any
   non-dotted-quad string).  This predicate lets the fixed-seed fallback
   reproduce Core's IP-only emptiness semantics: a parked hostname must NOT
   count as "the book has a usable address".

   IPv4: four all-integer dotted octets.  IPv6: contains ':' and every
   non-empty hextet is valid hex (covers "::1", "2001:db8::1", etc.).
   Anything else (a hostname like "seed.bitcoin.sipa.be") is NOT a literal. *)
let is_ip_literal (addr : string) : bool =
  match String.split_on_char '.' addr with
  | [a; b; c; d] when
      List.for_all (fun s -> s <> "" && int_of_string_opt s <> None)
        [a; b; c; d] -> true
  | _ ->
    (* IPv6 literal: must contain a ':' and every non-empty ':'-separated
       hextet must parse as hex (handles "::" elision via empty segments). *)
    if String.contains addr ':' then
      List.for_all
        (fun seg ->
           seg = ""  (* empty segment from "::" elision is fine *)
           || (match int_of_string_opt ("0x" ^ seg) with
               | Some _ -> true
               | None -> false))
        (String.split_on_char ':' addr)
    else
      false

(* Count entries in the address book that are *usable IP peers* for the
   fixed-seed emptiness check: real numeric IP literals (not parked DNS-seed
   hostnames) that are also routable.  Mirrors Core's
   GetReachableEmptyNetworks()/addrman.Size semantics, which only ever see
   resolved IPs.  Used solely by [maybe_add_fixed_seeds]. *)
let routable_ip_addr_count (pm : t) : int =
  Hashtbl.fold (fun addr _info acc ->
    if is_ip_literal addr && is_routable addr then acc + 1 else acc
  ) pm.known_addrs 0

(* Private helper: compute bucket index from a precomputed group string.
   Core: bucket = SHA256(key || group)[0] mod bucket_count.
   The group string is the output of NetGroupManager::GetGroup() — either
   the 4-byte big-endian ASN (when asmap is active) or the /16 "A.B" string. *)
let compute_bucket_group (key : string) (group : string) (bucket_count : int) : int =
  let input = key ^ group in
  let hash = Digestif.SHA256.(to_raw_string (digest_string input)) in
  let first_byte = Char.code (String.get hash 0) in
  first_byte mod bucket_count

(* Compute bucket index for an address using SHA256.
   Public entry-point: derives the /16 netgroup from [addr] and delegates.
   Internal callers that have a net_group_manager use compute_bucket_group
   via Asmap.get_group to get the ASN-aware group when asmap is active. *)
let compute_bucket (key : string) (addr : string) (bucket_count : int) : int =
  let group = netgroup_of addr in
  compute_bucket_group key group bucket_count

(* FIX-51 / W104-G3 carry-forward: compute_bucket variant that includes the
   source peer's netgroup in the hash, matching Bitcoin Core's GetNewBucket
   two-round construction:
     hash1 = SHA256(key || addr_group)
     bucket = SHA256(key || addr_group || (hash1[0] mod 64)) % bucket_count
   src_group should be the output of Asmap.get_group for the advertising peer.
   For tried-bucket use, pass src_group = "" (Core's GetTriedBucket passes
   GetGroup(addr) twice but the second use is for the inner hash, not a src). *)
let compute_bucket_with_src (key : string) (addr_group : string)
    (src_group : string) (bucket_count : int) : int =
  (* hash1: SHA256(key || addr_group) — determines the per-source slot *)
  let h1 = Digestif.SHA256.(to_raw_string (digest_string (key ^ addr_group))) in
  let slot = (Char.code (String.get h1 0)) mod 64 in
  let slot_str = String.make 1 (Char.chr slot) in
  (* hash2: SHA256(key || src_group || slot_str) *)
  let input2 = key ^ src_group ^ slot_str in
  let h2 = Digestif.SHA256.(to_raw_string (digest_string input2)) in
  (Char.code (String.get h2 0)) mod bucket_count

(* Compute keyed netgroup hash for eviction algorithm (public, uses /16) *)
let compute_keyed_netgroup (key : string) (addr : string) : int =
  let netgroup = netgroup_of addr in
  let input = key ^ netgroup in
  let hash = Digestif.SHA256.(to_raw_string (digest_string input)) in
  (* Use first 4 bytes as int *)
  (Char.code (String.get hash 0)) lor
  (Char.code (String.get hash 1) lsl 8) lor
  (Char.code (String.get hash 2) lsl 16) lor
  (Char.code (String.get hash 3) lsl 24)

(* ASN-aware keyed group hash — used internally for eviction when asmap is active *)
let compute_keyed_group_hash (key : string) (group : string) : int =
  let input = key ^ group in
  let hash = Digestif.SHA256.(to_raw_string (digest_string input)) in
  (Char.code (String.get hash 0)) lor
  (Char.code (String.get hash 1) lsl 8) lor
  (Char.code (String.get hash 2) lsl 16) lor
  (Char.code (String.get hash 3) lsl 24)

(* ASMap-aware netgroup for a specific peer manager (used for outbound diversity). *)
let netgroup_of_with_pm (pm : t) (addr : string) : string =
  Asmap.get_group pm.net_group_manager addr

(* Expose ASMap queries on the peer manager. *)
let get_mapped_as (pm : t) (addr : string) : int32 =
  Asmap.get_mapped_as pm.net_group_manager addr

let using_asmap (pm : t) : bool =
  Asmap.using_asmap pm.net_group_manager

(* Add address to new table bucket.
   Returns the bucket index, or -1 if the address is non-routable
   (matches Bitcoin Core AddrMan::AddSingle "if (!addr.IsRoutable()) return").
   FIX-51: uses Asmap.get_group so ASN bytes drive the bucket when asmap active. *)
let add_to_new_table (pm : t) (addr : string) : int =
  if not (is_routable addr) then -1
  else
  let group = Asmap.get_group pm.net_group_manager addr in
  let bucket = compute_bucket_group pm.bucket_key group new_bucket_count in
  let current = match Hashtbl.find_opt pm.new_table bucket with
    | Some addrs -> addrs
    | None -> []
  in
  (* Check if address already in bucket *)
  if List.mem addr current then
    bucket
  (* Check bucket capacity *)
  else if List.length current >= bucket_size then begin
    (* Bucket full - try to evict old entry *)
    match current with
    | [] -> bucket  (* Shouldn't happen *)
    | _ :: rest ->
      Hashtbl.replace pm.new_table bucket (addr :: rest);
      bucket
  end else begin
    Hashtbl.replace pm.new_table bucket (addr :: current);
    bucket
  end

(* Move address from new table to tried table (after successful connection).
   FIX-51: uses Asmap.get_group for both bucket lookups. *)
let move_to_tried_table (pm : t) (addr : string) : int =
  let group = Asmap.get_group pm.net_group_manager addr in
  let new_bucket = compute_bucket_group pm.bucket_key group new_bucket_count in
  let tried_bucket = compute_bucket_group pm.bucket_key group tried_bucket_count in
  (* Remove from new table *)
  (match Hashtbl.find_opt pm.new_table new_bucket with
   | Some addrs ->
     let filtered = List.filter (fun a -> a <> addr) addrs in
     if filtered = [] then
       Hashtbl.remove pm.new_table new_bucket
     else
       Hashtbl.replace pm.new_table new_bucket filtered
   | None -> ());
  (* Add to tried table *)
  let current = match Hashtbl.find_opt pm.tried_table tried_bucket with
    | Some addrs -> addrs
    | None -> []
  in
  if not (List.mem addr current) then begin
    if List.length current >= bucket_size then begin
      (* Bucket full - evict oldest entry *)
      match List.rev current with
      | [] -> ()
      | _ :: rest ->
        Hashtbl.replace pm.tried_table tried_bucket (addr :: List.rev rest)
    end else
      Hashtbl.replace pm.tried_table tried_bucket (addr :: current)
  end;
  tried_bucket

(* Check if address is in tried table.
   FIX-51: uses Asmap.get_group for consistent bucket lookup. *)
let is_in_tried_table (pm : t) (addr : string) : bool =
  let group = Asmap.get_group pm.net_group_manager addr in
  let bucket = compute_bucket_group pm.bucket_key group tried_bucket_count in
  match Hashtbl.find_opt pm.tried_table bucket with
  | Some addrs -> List.mem addr addrs
  | None -> false

(* Get total entries in new table *)
let new_table_size (pm : t) : int =
  Hashtbl.fold (fun _ addrs acc -> acc + List.length addrs) pm.new_table 0

(* Get total entries in tried table *)
let tried_table_size (pm : t) : int =
  Hashtbl.fold (fun _ addrs acc -> acc + List.length addrs) pm.tried_table 0

(* Record peer tx relay time for eviction algorithm *)
let record_peer_tx_time (pm : t) (peer_id : int) : unit =
  Hashtbl.replace pm.peer_last_tx_time peer_id (Unix.gettimeofday ())

(* Record peer block relay time for eviction algorithm *)
let record_peer_block_time (pm : t) (peer_id : int) : unit =
  Hashtbl.replace pm.peer_last_block_time peer_id (Unix.gettimeofday ())

(* Build eviction candidates from inbound peers.
   This matches Bitcoin Core's SelectNodeToEvict algorithm. *)
let build_eviction_candidates (pm : t) : eviction_candidate list =
  let now = Unix.gettimeofday () in
  List.filter_map (fun p ->
    if p.Peer.direction <> Peer.Inbound || p.Peer.state <> Peer.Ready then
      None
    else
      let connected = match Hashtbl.find_opt pm.peer_connected_time p.Peer.id with
        | Some t -> t
        | None -> now
      in
      let last_tx = match Hashtbl.find_opt pm.peer_last_tx_time p.Peer.id with
        | Some t -> t
        | None -> 0.0
      in
      let last_block = match Hashtbl.find_opt pm.peer_last_block_time p.Peer.id with
        | Some t -> t
        | None -> 0.0
      in
      Some {
        ec_peer = p;
        ec_connected = connected;
        ec_min_ping = p.Peer.latency;
        ec_last_block_time = last_block;
        ec_last_tx_time = last_tx;
        ec_keyed_netgroup = compute_keyed_group_hash pm.bucket_key (netgroup_of_with_pm pm p.Peer.addr);
        ec_relay_txs = true;  (* Assume all relay txs for now *)
        ec_prefer_evict = false;
      }
  ) pm.peers

(* Remove last k elements from sorted list that satisfy predicate.
   Works by reversing the list, removing the first k matches, then reversing back. *)
let erase_last_k_elements (lst : eviction_candidate list)
    (k : int) (pred : eviction_candidate -> bool) : eviction_candidate list =
  let erased = ref 0 in
  let rev = List.rev lst in
  let filtered = List.filter (fun c ->
    if !erased < k && pred c then begin
      incr erased;
      false
    end else
      true
  ) rev in
  List.rev filtered

(* Multi-criteria eviction algorithm matching Bitcoin Core.
   From Bitcoin Core eviction.cpp SelectNodeToEvict:
   1. Protect 4 peers by distinct netgroup
   2. Protect 8 peers by lowest ping
   3. Protect 4 peers by most recent tx relay
   4. Protect up to 8 non-tx-relay peers by most recent block relay
   5. Protect 4 peers by most recent block relay
   6. Protect half of remaining by longest connection time
   7. From remaining, evict peer from largest same-network group *)
let select_node_to_evict (pm : t) : Peer.peer option =
  let candidates = build_eviction_candidates pm in
  if List.length candidates = 0 then None
  else begin
    let candidates = ref candidates in
    (* 1. Protect 4 peers by distinct netgroup (deterministic by keyed hash) *)
    let sorted_by_netgroup = List.sort (fun a b ->
      compare a.ec_keyed_netgroup b.ec_keyed_netgroup
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_netgroup protect_by_netgroup
      (fun _ -> true);
    (* 2. Protect 8 peers by lowest ping *)
    let sorted_by_ping = List.sort (fun a b ->
      compare b.ec_min_ping a.ec_min_ping  (* Reverse: lowest at end *)
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_ping protect_by_ping
      (fun _ -> true);
    (* 3. Protect 4 peers by most recent tx relay *)
    let sorted_by_tx = List.sort (fun a b ->
      compare a.ec_last_tx_time b.ec_last_tx_time  (* Most recent at end *)
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_tx protect_by_tx_time
      (fun _ -> true);
    (* 4. Protect up to 8 non-tx-relay peers by most recent block relay *)
    let sorted_by_block_relay = List.sort (fun a b ->
      compare a.ec_last_block_time b.ec_last_block_time
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_block_relay protect_by_block_relay
      (fun c -> not c.ec_relay_txs);
    (* 5. Protect 4 peers by most recent block relay *)
    let sorted_by_block = List.sort (fun a b ->
      compare a.ec_last_block_time b.ec_last_block_time
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_block protect_by_block_time
      (fun _ -> true);
    (* 6. Protect half of remaining by longest connection time *)
    let half_to_protect = List.length !candidates / 2 in
    let sorted_by_connected = List.sort (fun a b ->
      compare b.ec_connected a.ec_connected  (* Oldest at end *)
    ) !candidates in
    candidates := erase_last_k_elements sorted_by_connected half_to_protect
      (fun _ -> true);
    (* 7. If any remain with prefer_evict, filter to only those *)
    if List.exists (fun c -> c.ec_prefer_evict) !candidates then
      candidates := List.filter (fun c -> c.ec_prefer_evict) !candidates;
    (* 8. Group by netgroup and find largest group *)
    if !candidates = [] then None
    else begin
      let netgroup_map = Hashtbl.create 16 in
      List.iter (fun c ->
        let ng = c.ec_keyed_netgroup in
        let current = match Hashtbl.find_opt netgroup_map ng with
          | Some lst -> lst
          | None -> []
        in
        Hashtbl.replace netgroup_map ng (c :: current)
      ) !candidates;
      (* Find netgroup with most connections and youngest member *)
      let largest_group = ref [] in
      let largest_size = ref 0 in
      let youngest_in_largest = ref max_float in
      Hashtbl.iter (fun _ group ->
        let size = List.length group in
        let youngest = List.fold_left (fun acc c ->
          min acc c.ec_connected
        ) max_float group in
        if size > !largest_size || (size = !largest_size && youngest > !youngest_in_largest) then begin
          largest_size := size;
          largest_group := group;
          youngest_in_largest := youngest
        end
      ) netgroup_map;
      (* Evict the youngest (most recently connected) in largest group *)
      match List.sort (fun a b -> compare b.ec_connected a.ec_connected) !largest_group with
      | c :: _ -> Some c.ec_peer
      | [] -> None
    end
  end

(* Evict one low-quality inbound peer to make room for a new connection.
   Uses multi-criteria algorithm matching Bitcoin Core:
   - Protect peers by netgroup diversity (4)
   - Protect by lowest ping (8)
   - Protect by recent tx relay (4)
   - Protect by recent block relay (8 block-relay-only + 4 general)
   - Protect by longest connection (half of remaining)
   - Evict from largest same-netgroup cluster *)
let evict_inbound_peer (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  let inbound_count = List.length (List.filter (fun p ->
    p.Peer.direction = Peer.Inbound && p.Peer.state = Peer.Ready
  ) pm.peers) in
  if inbound_count <= 8 then
    (* Not enough inbound peers to justify eviction *)
    Lwt.return_unit
  else
    match select_node_to_evict pm with
    | None -> Lwt.return_unit
    | Some victim ->
      Log.info (fun m -> m "Evicting inbound peer %d (%s) via multi-criteria algorithm"
        victim.Peer.id victim.Peer.addr);
      let* () = Peer.disconnect victim in
      pm.peers <- List.filter (fun p -> p.Peer.id <> victim.Peer.id) pm.peers;
      Hashtbl.remove pm.peer_last_tx_time victim.Peer.id;
      Hashtbl.remove pm.peer_last_block_time victim.Peer.id;
      Hashtbl.remove pm.peer_connected_time victim.Peer.id;
      Lwt.return_unit

(* Check if address is banned *)
let is_banned (pm : t) (addr : string) : bool =
  match Hashtbl.find_opt pm.known_addrs addr with
  | Some info -> info.banned_until > Unix.gettimeofday ()
  | None -> false

(* Resolve DNS seeds to peer addresses *)
let resolve_dns_seeds (network : Consensus.network_config) : peer_info list Lwt.t =
  let open Lwt.Syntax in
  let* results = Lwt_list.map_p (fun seed ->
    Lwt.catch (fun () ->
      let* addrs = Lwt_unix.getaddrinfo seed
        (string_of_int network.default_port)
        [Unix.AI_SOCKTYPE Unix.SOCK_STREAM] in
      Lwt.return (List.filter_map (fun ai ->
        match ai.Unix.ai_addr with
        | Unix.ADDR_INET (ip, _) ->
          let addr = Unix.string_of_inet_addr ip in
          Some { address = addr;
                 port = network.default_port;
                 services = 0L;
                 last_connected = 0.0;
                 last_attempt = 0.0;
                 last_success = 0.0;
                 failures = 0;
                 banned_until = 0.0;
                 source = Dns;
                 table_status = NotInTable }
        | _ -> None
      ) addrs)
    ) (fun _exn ->
      (* DNS resolution failed, return empty list *)
      Lwt.return []
    )
  ) network.dns_seeds in
  Lwt.return (List.concat results)

(* Get fallback peers for network *)
let get_fallback_peers (network : Consensus.network_config) : peer_info list =
  let peers = match network.name with
    | "mainnet" -> mainnet_fallback_peers
    | "testnet3" | "testnet4" -> testnet_fallback_peers
    | _ -> []
  in
  List.map (fun (addr, port) ->
    { address = addr;
      port;
      services = 0L;
      last_connected = 0.0;
      last_attempt = 0.0;
      last_success = 0.0;
      failures = 0;
      banned_until = 0.0;
      source = Manual;
      table_status = NotInTable }
  ) peers

(* Add a peer address to known addresses with bucketing.
   Non-routable addresses (RFC1918, loopback, link-local, etc.) are
   silently dropped, mirroring Bitcoin Core AddrMan::AddSingle(). *)
let add_known_addr (pm : t) (info : peer_info) : unit =
  if not (Hashtbl.mem pm.known_addrs info.address) then begin
    (* add_to_new_table returns -1 for non-routable addresses — drop them *)
    let bucket = add_to_new_table pm info.address in
    if bucket >= 0 then begin
      let info_with_bucket = { info with table_status = InNew bucket } in
      Hashtbl.replace pm.known_addrs info.address info_with_bucket
    end
  end

(* Split a curated seed "ip:port" string on the LAST ':' (IPv4-only set here,
   but last-colon split is forward-safe for bracketed forms).  Returns
   (ip, port) or None when the port is missing/unparseable. *)
let parse_fixed_seed (s : string) : (string * int) option =
  match String.rindex_opt s ':' with
  | None -> None
  | Some i ->
    let ip = String.sub s 0 i in
    let port_str = String.sub s (i + 1) (String.length s - i - 1) in
    (match int_of_string_opt port_str with
     | Some port when ip <> "" -> Some (ip, port)
     | _ -> None)

(* Inject the network's curated fixed-IP seeds into the address book.
   Mirrors Core net.cpp ConvertSeeds + addrman.Add(seed_addrs, "fixedseeds").
   Each entry carries the [FixedSeed] source tag; [add_known_addr] applies the
   normal routable/dedup filter (non-routable / already-known entries dropped),
   matching Core AddrMan::AddSingle.  Returns the number actually added. *)
let add_fixed_seeds (pm : t) : int =
  let before = Hashtbl.length pm.known_addrs in
  List.iter (fun entry ->
    match parse_fixed_seed entry with
    | None -> ()
    | Some (ip, port) ->
      add_known_addr pm {
        address = ip;
        port;
        services = Int64.of_int 1;  (* NODE_NETWORK *)
        last_connected = 0.0;
        last_attempt = 0.0;
        last_success = 0.0;
        failures = 0;
        banned_until = 0.0;
        source = FixedSeed;
        table_status = NotInTable;
      }
  ) pm.network.fixed_seeds;
  Hashtbl.length pm.known_addrs - before

(* Core net.cpp:2607-2643 (ThreadOpenConnections fixed-seed trigger).
   One-shot last-resort fallback: dial the curated fixed IPs only when ALL of:
     (1) ENABLED — not in --connect mode (Core folds -connect into the
         fixed-seed-off path) AND the per-network fixedSeeds list is non-empty
         (mainnet only; empty for testnet/regtest, matching Core clearing
         vFixedSeeds).
     (2) BOOK EMPTY — the address book has no usable IP peers.  Counts only
         numeric IP literals (not parked DNS-seed *hostnames* like
         "seed.bitcoin.sipa.be" that the hostname-fallback bootstrap adds
         before resolution), matching Core's GetReachableEmptyNetworks →
         addrman.Size semantics, which only ever see resolved IPs.  The naive
         Hashtbl.length test was always non-zero in production because the
         hostname fallback runs first and parks hostnames in known_addrs —
         so the fixed seeds never injected (dead code).
     (3) EITHER >60s elapsed since [start_ts] (Core: GetTime() > start + 1min,
         giving DNS / -addnode / -seednode time to populate addrman first),
         OR DNS seeding is disabled (pm.config.dns_seed = false) with no
         pinned source (Core's cheap !dnsseed && !use_seednodes shortcut —
         nothing to wait for, fire immediately).
   After firing, set the one-shot guard so subsequent ticks are no-ops.  This
   is layered AFTER the untouched normal DNS bootstrap — it never replaces DNS,
   never bypasses it.  Returns true iff it fired this tick. *)
let maybe_add_fixed_seeds (pm : t) : bool =
  (* (1) ENABLED *)
  if pm.fixed_seeds_added then false
  else if connect_only pm then false
  else if pm.network.fixed_seeds = [] then false
  (* (2) BOOK EMPTY — count only usable IP peers (resolved literals), NOT
     parked DNS-seed hostname placeholders, mirroring Core addrman.Size. *)
  else if routable_ip_addr_count pm <> 0 then false
  else begin
    (* (3) 60s grace elapsed, OR DNS disabled (nothing left to wait for) *)
    let grace_elapsed =
      Unix.gettimeofday () -. pm.start_ts > 60.0 in
    let dns_disabled_no_source = not pm.config.dns_seed in
    if grace_elapsed || dns_disabled_no_source then begin
      let added = add_fixed_seeds pm in
      pm.fixed_seeds_added <- true;  (* one-shot guard (Core add_fixed_seeds=false) *)
      Log.info (fun m -> m
        "Added %d fixed seeds (last-resort fallback: addrman empty, %s)"
        added
        (if dns_disabled_no_source then "DNS disabled" else "60s elapsed"));
      true
    end else
      false
  end

(* ========== Self-address advertisement (Bitcoin Core parity) ==========

   A listening node must tell the network where it can be reached, or nobody
   ever dials it: peers learn addresses only from addr/addrv2 gossip, and the
   only gossip source for OUR address is us.  Core does it in three parts,
   mirrored here (design follows blockbrew a255986, internal/p2p/localaddr.go):

   1. A table of local addresses (Core net.cpp mapLocalHost / AddLocal /
      SeenLocal).  Entries come from --externalip (score LOCAL_MANUAL = 4)
      and from discovery: an OUTBOUND peer's VERSION carries addr_recv, the
      address it sees us at.  A discovered entry's score is the number of
      distinct peer netgroups that confirmed it; it must reach
      [min_discovered_local_score] before it is advertised to OTHER peers,
      and it ages out after [discovered_local_addr_ttl] without a fresh
      confirmation, so a changed public IP replaces the old one.  Inbound
      peers only score an entry we already have (Core SeenLocal).
   2. The per-peer choice of what to advertise (Core GetLocalAddrForPeer,
      net.cpp:240-268).
   3. The send (Core net_processing.cpp MaybeSendAddr, ~5445-5479): only when
      listening and out of IBD, one addr/addrv2 carrying just our address
      right after the handshake, then again on a Poisson timer averaging 24h
      (AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL).  Never to block-relay-only or
      feeler connections (Core: m_addr_relay_enabled is false for them). *)

(* Core net.h LOCAL_MANUAL: address explicitly specified (-externalip). *)
let local_manual_score = 4

(* Core net_processing.cpp AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL = 24h. *)
let avg_local_address_broadcast_interval = 86400.0

(* How often the timer looks for peers whose next announcement is due; coarse
   is fine against a 24h mean.  Also bounds how long after leaving IBD the
   first (IBD-suppressed) announcement goes out. *)
let local_addr_check_interval = 60.0

(* A discovered entry not re-confirmed for this long is dropped. *)
let discovered_local_addr_ttl = 3.0 *. 3600.0

(* Distinct peer netgroups that must confirm a discovered address before it
   is advertised to other peers. *)
let min_discovered_local_score = 2

(* Cap on discovered entries (the weakest is evicted); peers cannot grow the
   table without bound. *)
let max_discovered_local_addrs = 8

(* Cap on the per-entry confirmer set (score ceiling). *)
let max_local_addr_confirmers = 64

(* ---- 16-byte address helpers (wire form, IPv4-mapped for IPv4) ---- *)

let ip16_is_v4 (b : string) : bool =
  String.length b = 16
  && String.sub b 0 10 = String.make 10 '\000'
  && b.[10] = '\xff' && b.[11] = '\xff'

let ip16_of_v4 (a : int) (b : int) (c : int) (d : int) : string =
  let s = Bytes.make 16 '\000' in
  Bytes.set s 10 '\xff'; Bytes.set s 11 '\xff';
  Bytes.set s 12 (Char.chr a); Bytes.set s 13 (Char.chr b);
  Bytes.set s 14 (Char.chr c); Bytes.set s 15 (Char.chr d);
  Bytes.to_string s

let parse_ipv4_octets (s : string) : (int * int * int * int) option =
  match String.split_on_char '.' s with
  | [a; b; c; d] ->
    let oct x =
      if x = "" || String.length x > 3
         || not (String.for_all (fun ch -> ch >= '0' && ch <= '9') x)
      then None
      else (match int_of_string_opt x with
          | Some v when v >= 0 && v <= 255 -> Some v
          | _ -> None)
    in
    (match oct a, oct b, oct c, oct d with
     | Some a, Some b, Some c, Some d -> Some (a, b, c, d)
     | _ -> None)
  | _ -> None

(* Parse a textual IPv6 address ("2001:db8::1", "::ffff:1.2.3.4") to its 16
   bytes.  No zone ids. *)
let parse_ipv6 (s : string) : string option =
  let hex_group g =
    if g = "" || String.length g > 4 then None
    else if not (String.for_all (fun c ->
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
        || (c >= 'A' && c <= 'F')) g) then None
    else Some (int_of_string ("0x" ^ g))
  in
  (* Groups of one side of "::"; a trailing dotted quad counts as 2 groups. *)
  let side (part : string) : int list option =
    if part = "" then Some []
    else begin
      let gs = String.split_on_char ':' part in
      let n = List.length gs in
      let rec go i acc = function
        | [] -> Some (List.rev acc)
        | [last] when i = n - 1 && String.contains last '.' ->
          (match parse_ipv4_octets last with
           | Some (a, b, c, d) ->
             Some (List.rev_append acc [ (a lsl 8) lor b; (c lsl 8) lor d ])
           | None -> None)
        | g :: rest ->
          (match hex_group g with
           | Some v -> go (i + 1) (v :: acc) rest
           | None -> None)
      in
      go 0 [] gs
    end
  in
  let rec find_dc i =
    if i + 1 >= String.length s then None
    else if s.[i] = ':' && s.[i + 1] = ':' then Some i
    else find_dc (i + 1)
  in
  let zeros k = List.init k (fun _ -> 0) in
  let groups =
    if not (String.contains s ':') then None
    else match find_dc 0 with
      | None ->
        (match side s with
         | Some l when List.length l = 8 -> Some l
         | _ -> None)
      | Some i ->
        let a = String.sub s 0 i in
        let b = String.sub s (i + 2) (String.length s - i - 2) in
        (* A second "::" is invalid. *)
        if (let rec has j = j + 1 < String.length b
                            && ((b.[j] = ':' && b.[j + 1] = ':') || has (j + 1))
            in has 0) then None
        else (match side a, side b with
            | Some l, Some r when List.length l + List.length r <= 7 ->
              Some (l @ zeros (8 - List.length l - List.length r) @ r)
            | _ -> None)
  in
  match groups with
  | Some gs when List.length gs = 8 ->
    let b = Bytes.create 16 in
    List.iteri (fun i g ->
      Bytes.set b (2 * i) (Char.chr ((g lsr 8) land 0xff));
      Bytes.set b (2 * i + 1) (Char.chr (g land 0xff))) gs;
    Some (Bytes.to_string b)
  | _ -> None

(* Parse an IP literal (dotted IPv4 or IPv6, optionally in brackets) to its
   16-byte wire form.  Hostnames -> None. *)
let ip16_of_string (s : string) : string option =
  let n = String.length s in
  let s = if n >= 2 && s.[0] = '[' && s.[n - 1] = ']'
    then String.sub s 1 (n - 2) else s in
  match parse_ipv4_octets s with
  | Some (a, b, c, d) -> Some (ip16_of_v4 a b c d)
  | None -> parse_ipv6 s

(* Human form: dotted quad for IPv4(-mapped), compressed-less hex groups
   (RFC 5952 zero compression) for IPv6. *)
let ip16_to_string (b : string) : string =
  if ip16_is_v4 b then
    Printf.sprintf "%d.%d.%d.%d"
      (Char.code b.[12]) (Char.code b.[13]) (Char.code b.[14]) (Char.code b.[15])
  else begin
    let g i = (Char.code b.[2 * i] lsl 8) lor Char.code b.[2 * i + 1] in
    let groups = Array.init 8 g in
    (* Longest run (>= 2) of zero groups gets "::". *)
    let best_start = ref (-1) and best_len = ref 0 in
    let i = ref 0 in
    while !i < 8 do
      if groups.(!i) = 0 then begin
        let j = ref !i in
        while !j < 8 && groups.(!j) = 0 do incr j done;
        if !j - !i > !best_len then begin best_start := !i; best_len := !j - !i end;
        i := !j
      end else incr i
    done;
    let hex k = Printf.sprintf "%x" groups.(k) in
    if !best_len < 2 then String.concat ":" (List.init 8 hex)
    else begin
      let left = List.init !best_start hex in
      let right = List.init (8 - !best_start - !best_len)
          (fun k -> hex (!best_start + !best_len + k)) in
      String.concat ":" left ^ "::" ^ String.concat ":" right
    end
  end

(* Core CNetAddr::IsRoutable for a 16-byte address.  IPv4(-mapped) reuses the
   node's existing [is_routable] (RFC1918 / loopback / link-local / RFC2544 /
   RFC6598 / RFC5737 ...).  IPv6 rejects: unspecified, loopback ::1,
   IPv4-compatible ::/96, link-local fe80::/10 (RFC4862), unique-local
   fc00::/7 (RFC4193), documentation 2001:db8::/32 (RFC3849), ORCHID
   2001:10::/28 (RFC4843) and ORCHIDv2 2001:20::/28 (RFC7343), and
   multicast ff00::/8. *)
let is_routable_ip16 (b : string) : bool =
  if String.length b <> 16 then false
  else if ip16_is_v4 b then is_routable (ip16_to_string b)
  else begin
    let u i = Char.code b.[i] in
    let prefix_zero n =
      let ok = ref true in
      for i = 0 to n - 1 do if u i <> 0 then ok := false done; !ok in
    if prefix_zero 12 then false  (* ::, ::1, IPv4-compatible *)
    else if u 0 = 0xfe && (u 1 land 0xc0) = 0x80 then false
    else if (u 0 land 0xfe) = 0xfc then false
    else if u 0 = 0x20 && u 1 = 0x01 && u 2 = 0x0d && u 3 = 0xb8 then false
    else if u 0 = 0x20 && u 1 = 0x01 && u 2 = 0x00
            && ((u 3 land 0xf0) = 0x10 || (u 3 land 0xf0) = 0x20) then false
    else if u 0 = 0xff then false
    else true
  end

(* A peer's address string (as stored on Peer.peer) is routable iff it is an
   IP literal and routable.  Hostnames are not. *)
let is_routable_ip_string (s : string) : bool =
  match ip16_of_string s with
  | Some b -> is_routable_ip16 b
  | None -> false

(* ---- The table ---- *)

let local_entry_score (e : local_addr_entry) : int =
  (if e.la_manual then local_manual_score else 0) + Hashtbl.length e.la_confirmers

(* May this entry be advertised to arbitrary peers? *)
let local_entry_usable (e : local_addr_entry) : bool =
  e.la_manual || Hashtbl.length e.la_confirmers >= min_discovered_local_score

let local_addrs_expire (pm : t) (now : float) : unit =
  let dead = Hashtbl.fold (fun k e acc ->
    if (not e.la_manual) && now -. e.la_last_seen > discovered_local_addr_ttl
    then k :: acc else acc) pm.local_addrs [] in
  List.iter (Hashtbl.remove pm.local_addrs) dead

(* Evict the weakest (lowest score, then oldest) discovered entry when the
   discovered set is full. *)
let local_addrs_make_room (pm : t) : unit =
  let n, worst = Hashtbl.fold (fun k e (n, worst) ->
    if e.la_manual then (n, worst)
    else begin
      let worse = match worst with
        | None -> true
        | Some (_, w) ->
          local_entry_score e < local_entry_score w
          || (local_entry_score e = local_entry_score w
              && e.la_last_seen < w.la_last_seen)
      in
      (n + 1, if worse then Some (k, e) else worst)
    end) pm.local_addrs (0, None) in
  match worst with
  | Some (k, _) when n >= max_discovered_local_addrs ->
    Hashtbl.remove pm.local_addrs k
  | _ -> ()

(* Record an operator-specified address (--externalip).  [port] 0 means the
   listen port.  Returns false for a non-routable address (Core AddLocal
   refuses those too). *)
let add_external_ip (pm : t) (ip16 : string) (port : int) : bool =
  if not (is_routable_ip16 ip16) then false
  else begin
    let port = if port = 0 then pm.listen_port else port in
    (match Hashtbl.find_opt pm.local_addrs ip16 with
     | Some e -> e.la_manual <- true; e.la_port <- port
     | None ->
       Hashtbl.replace pm.local_addrs ip16
         { la_ip = ip16; la_port = port; la_manual = true;
           la_confirmers = Hashtbl.create 4; la_last_seen = 0.0 });
    true
  end

(* Record that a peer in netgroup [group] sees us at [ip16].  [create]=false
   (inbound peers, Core SeenLocal) only scores an existing entry; true
   (outbound addr_recv discovery) creates one with [port]. *)
let local_addr_confirm (pm : t) ~(ip16 : string) ~(port : int)
    ~(group : string) ~(create : bool) (now : float) : bool =
  if not (is_routable_ip16 ip16) then false
  else begin
    local_addrs_expire pm now;
    let entry = match Hashtbl.find_opt pm.local_addrs ip16 with
      | Some e -> Some e
      | None when create ->
        local_addrs_make_room pm;
        let e = { la_ip = ip16; la_port = port; la_manual = false;
                  la_confirmers = Hashtbl.create 4; la_last_seen = now } in
        Hashtbl.replace pm.local_addrs ip16 e;
        Some e
      | None -> None
    in
    match entry with
    | None -> false
    | Some e ->
      if Hashtbl.length e.la_confirmers < max_local_addr_confirmers then
        Hashtbl.replace e.la_confirmers group ();
      e.la_last_seen <- now;
      true
  end

(* Best usable local address for a peer (Core GetLocal): same address family
   as the peer first, then highest score, then most recently confirmed.
   Returns (ip16, port, score). *)
let local_addr_best (pm : t) ?(peer_ip16 : string option) (now : float)
    : (string * int * int) option =
  local_addrs_expire pm now;
  let reach e = match peer_ip16 with
    | None -> 0
    | Some p -> if ip16_is_v4 e.la_ip = ip16_is_v4 p then 1 else 0 in
  let better e b =
    reach e > reach b
    || (reach e = reach b
        && (local_entry_score e > local_entry_score b
            || (local_entry_score e = local_entry_score b
                && e.la_last_seen > b.la_last_seen)))
  in
  let best = Hashtbl.fold (fun _ e acc ->
    if not (local_entry_usable e) then acc
    else match acc with
      | Some b when not (better e b) -> acc
      | _ -> Some e) pm.local_addrs None in
  Option.map (fun e -> (e.la_ip, e.la_port, local_entry_score e)) best

(* getnetworkinfo.localaddresses: (address, port, score), highest score
   first. *)
let local_addresses (pm : t) : (string * int * int) list =
  local_addrs_expire pm (Unix.gettimeofday ());
  Hashtbl.fold (fun _ e acc ->
    (ip16_to_string e.la_ip, e.la_port, local_entry_score e) :: acc)
    pm.local_addrs []
  |> List.sort (fun (a1, _, s1) (a2, _, s2) ->
    if s1 <> s2 then compare s2 s1 else compare a1 a2)

(* Is [s] (an IP string, e.g. from an incoming addr) one of our own
   addresses?  Used to keep our own address out of addrman. *)
let is_local_ip_string (pm : t) (s : string) : bool =
  match ip16_of_string s with
  | Some b -> Hashtbl.mem pm.local_addrs b
  | None -> false

let peer_ip16 (peer : Peer.peer) : string option = ip16_of_string peer.Peer.addr

(* The peer's own view of us (VERSION addr_recv) as (ip16, port). *)
let peer_addr_local (peer : Peer.peer) : (string * int) option =
  match Peer.addr_local peer with
  | Some na when Cstruct.length na.Types.addr = 16 ->
    Some (Cstruct.to_string na.Types.addr, na.Types.port)
  | _ -> None

(* Handle a peer's VERSION addr_recv (Core ProcessMessage VERSION ->
   SetAddrLocal / SeenLocal).  An OUTBOUND peer's view of us is a discovery
   (only with --discover, only when both it and the peer are routable, Core
   IsPeerAddrLocalGood), stored with OUR LISTEN PORT (the peer saw our
   ephemeral source port, which is useless to anyone).  An inbound peer's
   view only scores an address we already know. *)
let note_version_addr_recv (pm : t) (peer : Peer.peer) (now : float) : unit =
  if pm.discover && pm.listen_port <> 0 && is_routable_ip_string peer.Peer.addr then
    match peer_addr_local peer with
    | Some (ip16, _) when is_routable_ip16 ip16 ->
      let group = netgroup_of_with_pm pm peer.Peer.addr in
      let create = peer.Peer.direction = Peer.Outbound in
      if local_addr_confirm pm ~ip16 ~port:pm.listen_port ~group ~create now
      then Log.debug (fun m -> m "Peer %d (%s) sees us at %s"
          peer.Peer.id peer.Peer.addr (ip16_to_string ip16))
    | _ -> ()

(* Pick the address to advertise to [peer] (Core GetLocalAddrForPeer,
   net.cpp:240-268): the best table entry (or no IP + our listen port); if
   the peer's own view of us is good (Core IsPeerAddrLocalGood), use it when
   the table has nothing routable, else at 1/2 odds (1/8 when the best entry
   scores above LOCAL_MANUAL).  For an inbound peer its view carries the
   port it dialed — our listen port — so take IP+port; an outbound peer saw
   our ephemeral port, so take only the IP. *)
let local_addr_for_peer (pm : t) (peer : Peer.peer) (now : float)
    : (string * int) option =
  let best = local_addr_best pm ?peer_ip16:(peer_ip16 peer) now in
  let ip, port, score = match best with
    | Some (ip, port, score) -> (Some ip, port, score)
    | None -> (None, pm.listen_port, 0)
  in
  let seen = peer_addr_local peer in
  let peer_good = match seen with
    | Some (sip, _) ->
      pm.discover && is_routable_ip_string peer.Peer.addr && is_routable_ip16 sip
    | None -> false
  in
  let ip, port =
    match seen with
    | Some (sip, sport) when peer_good
                          && (ip = None
                              || Random.int (if score > local_manual_score then 8 else 2) = 0) ->
      if peer.Peer.direction = Peer.Inbound then (Some sip, sport) else (Some sip, port)
    | _ -> (ip, port)
  in
  match ip with
  | Some ip when is_routable_ip16 ip && port <> 0 -> Some (ip, port)
  | _ -> None

(* Build the one-entry self-announcement: addrv2 when the peer sent
   sendaddrv2 (BIP-155), else legacy addr.  Services = what we sent in
   VERSION, time = now, port = the advertised (listen) port. *)
let build_local_addr_msg ~(sendaddrv2 : bool) ~(ip16 : string) ~(port : int)
    ~(services : int64) ~(now : float) : P2p.message_payload =
  let ts = Int32.of_float now in
  if sendaddrv2 then begin
    let v4 = ip16_is_v4 ip16 in
    P2p.Addrv2Msg [ {
      P2p.v2_time = ts;
      v2_services = services;
      v2_network_id = (if v4 then P2p.Addrv2_IPv4 else P2p.Addrv2_IPv6);
      v2_addr = Cstruct.of_string (if v4 then String.sub ip16 12 4 else ip16);
      v2_port = port } ]
  end else
    P2p.AddrMsg [ (ts, { Types.services; addr = Cstruct.of_string ip16; port }) ]

(* Core MaybeSendAddr's self-announcement block, minus the send: decide
   whether [peer] is due, advance its Poisson timer, and return the message
   to send.  Gates: listening, handshake complete, not a block-relay-only
   link (feelers never enter [pm.peers]), not in IBD.  The IBD gate leaves
   the timer untouched, so the first announcement goes out on the first
   timer tick after IBD ends. *)
let local_addr_msg_for_peer (pm : t) (peer : Peer.peer) (now : float)
    : P2p.message_payload option =
  if pm.listen_port = 0 then None
  else if not peer.Peer.handshake_complete then None
  else if peer.Peer.block_relay_only then None
  else if pm.is_ibd () then None
  else begin
    let due = match Hashtbl.find_opt pm.next_local_addr_send peer.Peer.id with
      | None -> true
      | Some t -> now >= t
    in
    if not due then None
    else begin
      Hashtbl.replace pm.next_local_addr_send peer.Peer.id
        (now +. Peer.poisson_delay avg_local_address_broadcast_interval);
      match local_addr_for_peer pm peer now with
      | None -> None
      | Some (ip16, port) ->
        Some (build_local_addr_msg ~sendaddrv2:peer.Peer.sendaddrv2 ~ip16 ~port
                ~services:(Peer.services_to_int64 (Peer.our_services ())) ~now)
    end
  end

(* Send our address to [peer] if it is due.  Returns true when sent. *)
let maybe_send_local_addr (pm : t) (peer : Peer.peer) (now : float) : bool Lwt.t =
  match local_addr_msg_for_peer pm peer now with
  | None -> Lwt.return_false
  | Some msg ->
    Log.debug (fun m -> m "Advertising our address to peer %d (%s)"
      peer.Peer.id peer.Peer.addr);
    Lwt.catch
      (fun () -> Lwt.map (fun () -> true) (Peer.send_message peer msg))
      (fun _ -> Lwt.return_false)

(* Called once a peer's handshake has completed and it is in [pm.peers]:
   learn from its addr_recv, then make the initial self-announcement. *)
let on_peer_handshake (pm : t) (peer : Peer.peer) : unit =
  let now = Unix.gettimeofday () in
  note_version_addr_recv pm peer now;
  Lwt.async (fun () ->
    Lwt.map ignore (maybe_send_local_addr pm peer now))

(* Re-announce our address to each peer on its Poisson timer (and deliver
   the first announcement that IBD held back). *)
let start_local_addr_timer (pm : t) : unit =
  let rec loop () =
    let open Lwt.Syntax in
    let* () = Lwt_unix.sleep local_addr_check_interval in
    if not pm.running then Lwt.return_unit
    else begin
      let now = Unix.gettimeofday () in
      let* () = Lwt_list.iter_p (fun p ->
        Lwt.map ignore (maybe_send_local_addr pm p now)) pm.peers in
      loop ()
    end
  in
  Lwt.async loop

(* Check if connecting to this address would violate outbound netgroup diversity *)
let would_violate_netgroup_diversity (pm : t) (addr : string) : bool =
  let netgroup = netgroup_of_with_pm pm addr in
  Hashtbl.mem pm.outbound_netgroups netgroup

(* True if at least one established outbound peer in [pm.peers] occupies [ng]. *)
let has_connected_outbound_in_netgroup (pm : t) (ng : string) : bool =
  List.exists (fun p ->
    p.Peer.direction = Peer.Outbound
    && netgroup_of_with_pm pm p.Peer.addr = ng
  ) pm.peers

(* True if at least one in-flight outbound dial occupies [ng]. *)
let has_inflight_dial_in_netgroup (pm : t) (ng : string) : bool =
  Hashtbl.fold (fun (a, _port) _kind acc ->
    acc || netgroup_of_with_pm pm a = ng
  ) pm.outbound_dialing false

(* Clear [ng] from [pm.outbound_netgroups] only when no remaining connected
   outbound peer and no in-flight outbound dial still holds it. *)
let release_netgroup_if_unused (pm : t) (ng : string) : unit =
  if not (has_connected_outbound_in_netgroup pm ng)
     && not (has_inflight_dial_in_netgroup pm ng)
  then
    Hashtbl.remove pm.outbound_netgroups ng

let inflight_dial_count (pm : t) (kind : outbound_dial_kind) : int =
  Hashtbl.fold (fun _ k acc -> if k = kind then acc + 1 else acc)
    pm.outbound_dialing 0

let active_outbound_count (pm : t) : int =
  List.length (List.filter (fun p ->
    p.Peer.state = Peer.Ready && p.Peer.direction = Peer.Outbound
    && not p.Peer.block_relay_only
  ) pm.peers)

(* Connect to a peer and add to active peers.
   Reserves both (addr, port) and its netgroup synchronously before the first
   bind and re-checks slot/diversity invariants after the async handshake so
   concurrent dials never overshoot [max_outbound] or duplicate a netgroup. *)
let add_peer (pm : t) (addr : string) (port : int) : unit Lwt.t =
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  (* Check connection limits *)
  let outbound_count = outbound_peer_count pm in
  if outbound_count >= pm.config.max_outbound then
    Lwt.return_unit
  (* Already connected? Compare (addr, port) — IP-only would forbid a
     second peer on the same host (e.g. multiple nodes on 127.0.0.1). *)
  else if List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers then
    Lwt.return_unit
  (* Already dialing this (addr, port)? *)
  else if Hashtbl.mem pm.outbound_dialing (addr, port) then
    Lwt.return_unit
  (* Check if banned *)
  else if is_banned pm addr then
    Lwt.return_unit
  (* Eclipse protection: enforce netgroup diversity for outbound *)
  else if would_violate_netgroup_diversity pm addr then begin
    Log.debug (fun m -> m "Skipping %s: netgroup %s already connected"
      addr (netgroup_of_with_pm pm addr));
    Lwt.return_unit
  end
  else begin
    let ng = netgroup_of_with_pm pm addr in
    let was_running = pm.running in
    let released_candidate = ref false in
    Hashtbl.replace pm.outbound_dialing (addr, port) DialFullRelay;
    Hashtbl.replace pm.outbound_netgroups ng true;
    Lwt.finalize (fun () ->
      let id = pm.next_peer_id in
      pm.next_peer_id <- pm.next_peer_id + 1;
      (* Update last_attempt (restored if a sibling dial wins the slot first) *)
      let prev_last_attempt =
        match Hashtbl.find_opt pm.known_addrs addr with
        | Some info ->
          Hashtbl.replace pm.known_addrs addr { info with last_attempt = now };
          Some info.last_attempt
        | None -> None
      in
      let restore_last_attempt () =
        match prev_last_attempt, Hashtbl.find_opt pm.known_addrs addr with
        | Some prev, Some cur ->
          Hashtbl.replace pm.known_addrs addr { cur with last_attempt = prev }
        | _ -> ()
      in
      let peer_ref = ref None in
      Lwt.catch (fun () ->
        (* connect_outbound_negotiated tries BIP-324 v2 first (when
           CAMLCOIN_BIP324_V2_OUTBOUND=1 and the address is not in the
           v1-only LRU cache), falling back to v1 on a fresh socket. The
           function performs the application version/verack itself (over v2
           cipher when negotiated, plaintext otherwise), so the previous
           [Peer.perform_handshake] call is not needed.
           FIX-56: pass [pm.config.proxy_config] so .onion / .b32.i2p /
           fc00::/8 dials honour the operator's --proxy / --onion /
           --i2psam / --cjdnsreachable settings instead of always doing
           a direct TCP connect (closed W117 BUG-2). *)
        let* peer = Peer.connect_outbound_negotiated
          ~network:pm.network ~addr ~port ~id ~our_height:pm.our_height
          ~proxy_config:(Some pm.config.proxy_config) () in
        peer_ref := Some peer;
        (* Re-check outbound budget, duplicate peer, netgroup diversity, and
           network_active/running state after the async handshake: a faster
           concurrent dial may have already filled the slot or netgroup. *)
        if (not pm.network_active)
           || (was_running && not pm.running)
           || is_banned pm addr
           || outbound_peer_count pm >= pm.config.max_outbound
           || List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers
           || has_connected_outbound_in_netgroup pm ng
        then begin
          restore_last_attempt ();
          released_candidate := true;
          let* () = Lwt.catch
            (fun () -> Peer.disconnect peer)
            (fun _ -> Lwt.return_unit)
          in
          Lwt.return_unit
        end else begin
          pm.peers <- peer :: pm.peers;
          (* Track connection time for eviction algorithm *)
          Hashtbl.replace pm.peer_connected_time peer.Peer.id now;
          (* Initialize stale peer tracking *)
          Hashtbl.replace pm.stale_state peer.Peer.id (create_stale_state ());
          (* Track outbound netgroup for diversity *)
          Hashtbl.replace pm.outbound_netgroups ng true;
          (* Start inventory trickling for this peer *)
          Lwt.async (fun () -> Peer.start_trickling peer);
          (* Start message loop if enabled (no-op before enable_message_loops) *)
          pm.start_msg_loop peer;
          (* Self-address discovery + initial announcement (Core MaybeSendAddr). *)
          on_peer_handshake pm peer;
          (* Move address to tried table (successful connection) *)
          let tried_bucket = move_to_tried_table pm addr in
          (* Update known_addrs with successful connection *)
          (match Hashtbl.find_opt pm.known_addrs addr with
           | Some info ->
             Hashtbl.replace pm.known_addrs addr
               { info with
                 last_connected = now;
                 last_success = now;
                 failures = 0;
                 table_status = InTried tried_bucket }
           | None ->
             Hashtbl.replace pm.known_addrs addr
               { address = addr;
                 port;
                 services = Peer.services_to_int64 peer.services;
                 last_connected = now;
                 last_attempt = now;
                 last_success = now;
                 failures = 0;
                 banned_until = 0.0;
                 source = Manual;
                 table_status = InTried tried_bucket });
          Lwt.return_unit
        end
      ) (fun exn ->
        (* Connection or handshake failed: if Peer.connect succeeded but a
           later step (e.g. perform_handshake) raised, the peer's fd and
           Lwt_io channels need to be torn down here. If Peer.connect
           itself raised, the fd was already closed by its internal
           Lwt.catch wrapper (see Peer.connect). *)
        let* () = match !peer_ref with
          | None -> Lwt.return_unit
          | Some peer ->
            Lwt.catch
              (fun () -> Peer.disconnect peer)
              (fun _ -> Lwt.return_unit)
        in
        (* Connection failed, record failure *)
        Log.debug (fun m -> m "Connection to %s:%d failed: %s"
          addr port (Printexc.to_string exn));
        (match Hashtbl.find_opt pm.known_addrs addr with
         | Some info ->
           Hashtbl.replace pm.known_addrs addr
             { info with
               failures = info.failures + 1;
               last_attempt = now }
         | None -> ());
        Lwt.return_unit
      )
    ) (fun () ->
      Hashtbl.remove pm.outbound_dialing (addr, port);
      release_netgroup_if_unused pm ng;
      if !released_candidate
         && pm.running && pm.network_active && not (connect_only pm)
         && block_relay_only_count pm < pm.config.max_block_relay_only
      then
        wake_maintain pm;
      Lwt.return_unit)
  end

(* Force-connect a peer (for addnode RPC / --connect): bypasses outbound limit
   and netgroup diversity checks, while still reserving (addr, port) and its
   netgroup while in flight so automatic dials do not collide with it. *)
let force_add_peer (pm : t) (addr : string) (port : int) : unit Lwt.t =
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  if List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers then
    Lwt.return_unit
  else if Hashtbl.mem pm.outbound_dialing (addr, port) then
    Lwt.return_unit
  else if is_banned pm addr then
    Lwt.return_unit
  else begin
    let ng = netgroup_of_with_pm pm addr in
    let was_running = pm.running in
    Hashtbl.replace pm.outbound_dialing (addr, port) DialManual;
    Hashtbl.replace pm.outbound_netgroups ng true;
    Lwt.finalize (fun () ->
      let id = pm.next_peer_id in
      pm.next_peer_id <- pm.next_peer_id + 1;
      (match Hashtbl.find_opt pm.known_addrs addr with
       | Some info ->
         Hashtbl.replace pm.known_addrs addr
           { info with last_attempt = now }
       | None -> ());
      let peer_ref = ref None in
      Lwt.catch (fun () ->
        (* FIX-56: addnode RPC path also routes through configured proxy. *)
        let* peer = Peer.connect_outbound_negotiated
          ~network:pm.network ~addr ~port ~id ~our_height:pm.our_height
          ~proxy_config:(Some pm.config.proxy_config) () in
        peer_ref := Some peer;
        if (was_running && not pm.running)
           || is_banned pm addr
           || List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers
        then begin
          let* () = Lwt.catch
            (fun () -> Peer.disconnect peer)
            (fun _ -> Lwt.return_unit)
          in
          Lwt.return_unit
        end else begin
          pm.peers <- peer :: pm.peers;
          Hashtbl.replace pm.peer_connected_time peer.Peer.id now;
          Hashtbl.replace pm.stale_state peer.Peer.id (create_stale_state ());
          Hashtbl.replace pm.outbound_netgroups ng true;
          Lwt.async (fun () -> Peer.start_trickling peer);
          pm.start_msg_loop peer;
          (* Self-address discovery + initial announcement (Core MaybeSendAddr). *)
          on_peer_handshake pm peer;
          let tried_bucket = move_to_tried_table pm addr in
          (match Hashtbl.find_opt pm.known_addrs addr with
           | Some info ->
             Hashtbl.replace pm.known_addrs addr
               { info with
                 last_connected = now;
                 last_success = now;
                 failures = 0;
                 table_status = InTried tried_bucket }
           | None ->
             Hashtbl.replace pm.known_addrs addr
               { address = addr;
                 port;
                 services = Peer.services_to_int64 peer.services;
                 last_connected = now;
                 last_attempt = now;
                 last_success = now;
                 failures = 0;
                 banned_until = 0.0;
                 source = Manual;
                 table_status = InTried tried_bucket });
          Lwt.return_unit
        end
      ) (fun exn ->
        (* Tear down peer fd/channels on handshake failure; Peer.connect
           already closed its own fd if it was the one to raise. *)
        let* () = match !peer_ref with
          | None -> Lwt.return_unit
          | Some peer ->
            Lwt.catch
              (fun () -> Peer.disconnect peer)
              (fun _ -> Lwt.return_unit)
        in
        Log.debug (fun m -> m "Force connect to %s:%d failed: %s"
          addr port (Printexc.to_string exn));
        (match Hashtbl.find_opt pm.known_addrs addr with
         | Some info ->
           Hashtbl.replace pm.known_addrs addr
             { info with
               failures = info.failures + 1;
               last_attempt = now }
         | None -> ());
        Lwt.return_unit
      )
    ) (fun () ->
      Hashtbl.remove pm.outbound_dialing (addr, port);
      release_netgroup_if_unused pm ng;
      Lwt.return_unit)
  end

(* Connect a block-relay-only peer: reserves (addr, port) and its netgroup
   before the first bind, re-checks diversity/slot limits after the handshake,
   and marks the peer as block_relay_only=true so it never relays transactions. *)
let add_block_relay_peer (pm : t) (addr : string) (port : int) : unit Lwt.t =
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  if block_relay_only_count pm >= pm.config.max_block_relay_only then
    Lwt.return_unit
  else if List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers then
    Lwt.return_unit
  else if Hashtbl.mem pm.outbound_dialing (addr, port) then
    Lwt.return_unit
  else if is_banned pm addr then
    Lwt.return_unit
  else if would_violate_netgroup_diversity pm addr then
    Lwt.return_unit
  else begin
    let ng = netgroup_of_with_pm pm addr in
    let was_running = pm.running in
    let released_candidate = ref false in
    Hashtbl.replace pm.outbound_dialing (addr, port) DialBlockRelay;
    Hashtbl.replace pm.outbound_netgroups ng true;
    Lwt.finalize (fun () ->
      let id = pm.next_peer_id in
      pm.next_peer_id <- pm.next_peer_id + 1;
      let prev_last_attempt =
        match Hashtbl.find_opt pm.known_addrs addr with
        | Some info ->
          Hashtbl.replace pm.known_addrs addr { info with last_attempt = now };
          Some info.last_attempt
        | None -> None
      in
      let restore_last_attempt () =
        match prev_last_attempt, Hashtbl.find_opt pm.known_addrs addr with
        | Some prev, Some cur ->
          Hashtbl.replace pm.known_addrs addr { cur with last_attempt = prev }
        | _ -> ()
      in
      let peer_ref = ref None in
      Lwt.catch (fun () ->
        (* FIX-56: block-relay-only outbound also routes through configured
           proxy / overlay. *)
        let* peer = Peer.connect_outbound_negotiated
          ~network:pm.network ~addr ~port ~id ~our_height:pm.our_height
          ~proxy_config:(Some pm.config.proxy_config) () in
        peer_ref := Some peer;
        if (not pm.network_active)
           || (was_running && not pm.running)
           || is_banned pm addr
           || block_relay_only_count pm >= pm.config.max_block_relay_only
           || List.exists (fun p -> p.Peer.addr = addr && p.Peer.port = port) pm.peers
           || has_connected_outbound_in_netgroup pm ng
        then begin
          restore_last_attempt ();
          released_candidate := true;
          let* () = Lwt.catch
            (fun () -> Peer.disconnect peer)
            (fun _ -> Lwt.return_unit)
          in
          Lwt.return_unit
        end else begin
          peer.Peer.block_relay_only <- true;
          pm.peers <- peer :: pm.peers;
          Hashtbl.replace pm.peer_connected_time peer.Peer.id now;
          Hashtbl.replace pm.stale_state peer.Peer.id (create_stale_state ());
          Hashtbl.replace pm.outbound_netgroups ng true;
          Lwt.async (fun () -> Peer.start_trickling peer);
          (* Start message loop if enabled (no-op before enable_message_loops) *)
          pm.start_msg_loop peer;
          (* Self-address discovery + initial announcement (Core MaybeSendAddr). *)
          on_peer_handshake pm peer;
          let tried_bucket = move_to_tried_table pm addr in
          (match Hashtbl.find_opt pm.known_addrs addr with
           | Some info ->
             Hashtbl.replace pm.known_addrs addr
               { info with last_connected = now; last_success = now;
                 failures = 0; table_status = InTried tried_bucket }
           | None ->
             Hashtbl.replace pm.known_addrs addr
               { address = addr; port;
                 services = Peer.services_to_int64 peer.services;
                 last_connected = now; last_attempt = now; last_success = now;
                 failures = 0; banned_until = 0.0; source = Manual;
                 table_status = InTried tried_bucket });
          Log.info (fun m -> m "Connected block-relay-only peer %d (%s)" peer.Peer.id addr);
          Lwt.return_unit
        end
      ) (fun _exn ->
        (* Tear down peer fd/channels if handshake failed after connect. *)
        let* () = match !peer_ref with
          | None -> Lwt.return_unit
          | Some peer ->
            Lwt.catch
              (fun () -> Peer.disconnect peer)
              (fun _ -> Lwt.return_unit)
        in
        (match Hashtbl.find_opt pm.known_addrs addr with
         | Some info ->
           Hashtbl.replace pm.known_addrs addr
             { info with failures = info.failures + 1; last_attempt = now }
         | None -> ());
        Lwt.return_unit
      )
    ) (fun () ->
      Hashtbl.remove pm.outbound_dialing (addr, port);
      release_netgroup_if_unused pm ng;
      if !released_candidate
         && pm.running && pm.network_active && not (connect_only pm)
         && active_outbound_count pm < pm.config.max_outbound
      then
        wake_maintain pm;
      Lwt.return_unit)
  end

(* Remove a peer by id *)
let remove_peer (pm : t) (peer_id : int) : unit Lwt.t =
  let open Lwt.Syntax in
  match List.find_opt (fun p -> p.Peer.id = peer_id) pm.peers with
  | None -> Lwt.return_unit
  | Some peer ->
    let* () = Peer.disconnect peer in
    (* Roll this peer's final byte counts into the node-global totals before
       it leaves [peers], so getnettotals stays monotonic across the peer's
       lifetime (Core CConnman accumulates into m_total_bytes_* in
       RecordBytesRecv/Sent regardless of the peer's later disconnect). *)
    pm.disconnected_bytes_recv <-
      pm.disconnected_bytes_recv + peer.Peer.bytes_received;
    pm.disconnected_bytes_sent <-
      pm.disconnected_bytes_sent + peer.Peer.bytes_sent;
    pm.peers <- List.filter (fun p -> p.Peer.id <> peer_id) pm.peers;
    Hashtbl.remove pm.chain_sync_behind_since peer_id;
    (* Clean up eviction tracking *)
    Hashtbl.remove pm.peer_last_tx_time peer_id;
    Hashtbl.remove pm.peer_last_block_time peer_id;
    Hashtbl.remove pm.peer_connected_time peer_id;
    (* Clean up getaddr one-shot guard + inbound-addr token bucket (anti-DoS). *)
    Hashtbl.remove pm.getaddr_recvd peer_id;
    Hashtbl.remove pm.addr_token peer_id;
    Hashtbl.remove pm.next_local_addr_send peer_id;
    (* Clean up stale peer tracking *)
    Hashtbl.remove pm.stale_state peer_id;
    (* Remove from outbound netgroup tracking only when no remaining connected
       outbound peer and no in-flight outbound dial still holds the netgroup. *)
    if peer.Peer.direction = Peer.Outbound then
      release_netgroup_if_unused pm (netgroup_of_with_pm pm peer.Peer.addr);
    (* Remove from high-bandwidth compact block list (BIP 152) *)
    pm.hb_compact_peers <- List.filter ((<>) peer_id) pm.hb_compact_peers;
    List.iter (fun hook -> try hook peer_id with _ -> ()) pm.peer_removed_hooks;
    (* Immediately trigger outbound refill when an outbound peer drops so
       neither full-relay nor block-relay sits below target waiting for the
       periodic maintenance sleep. *)
    if peer.Peer.direction = Peer.Outbound
       && pm.running && pm.network_active && not (connect_only pm)
    then begin
      pm.trigger_refill ();
      wake_maintain pm
    end;
    Lwt.return_unit

(* Ban a peer *)
let ban_peer (pm : t) (peer_id : int) ?(duration = 86400.0) () : unit Lwt.t =
  match List.find_opt (fun p -> p.Peer.id = peer_id) pm.peers with
  | None -> Lwt.return_unit
  | Some peer ->
    Hashtbl.replace pm.known_addrs peer.addr
      { address = peer.addr;
        port = peer.port;
        services = Peer.services_to_int64 peer.services;
        last_connected = 0.0;
        last_attempt = 0.0;
        last_success = 0.0;
        failures = 0;
        banned_until = Unix.gettimeofday () +. duration;
        source = Addr;
        table_status = NotInTable };
    remove_peer pm peer_id

(* Ban a peer by address *)
let ban_addr (pm : t) (addr : string) ?(duration = 86400.0) () : unit =
  match Hashtbl.find_opt pm.known_addrs addr with
  | Some info ->
    Hashtbl.replace pm.known_addrs addr
      { info with banned_until = Unix.gettimeofday () +. duration }
  | None ->
    Hashtbl.replace pm.known_addrs addr
      { address = addr;
        port = 0;
        services = 0L;
        last_connected = 0.0;
        last_attempt = 0.0;
        last_success = 0.0;
        failures = 0;
        banned_until = Unix.gettimeofday () +. duration;
        source = Addr;
        table_status = NotInTable }

(* Unban an address *)
let unban_addr (pm : t) (addr : string) : unit =
  match Hashtbl.find_opt pm.known_addrs addr with
  | Some info ->
    Hashtbl.replace pm.known_addrs addr { info with banned_until = 0.0 }
  | None -> ()

(* Clear all bans *)
let clear_bans (pm : t) : unit =
  Hashtbl.iter (fun addr info ->
    if info.banned_until > 0.0 then
      Hashtbl.replace pm.known_addrs addr { info with banned_until = 0.0 }
  ) pm.known_addrs

(* Get list of all banned addresses with expiry times *)
let get_banned_list (pm : t) : (string * float) list =
  let now = Unix.gettimeofday () in
  Hashtbl.fold (fun addr info acc ->
    if info.banned_until > now then
      (addr, info.banned_until) :: acc
    else
      acc
  ) pm.known_addrs []

(* Record misbehavior for a peer.  Bans the peer if accumulated score >= 100.
   NoBan / manually-connected / local peers are only disconnected (no ban entry)
   — mirrors Bitcoin Core MaybeDiscourageAndDisconnect (net_processing.cpp:5083). *)
let record_peer_misbehavior (pm : t) (peer_id : int) (score : int)
    (_reason : string) : unit Lwt.t =
  match List.find_opt (fun p -> p.Peer.id = peer_id) pm.peers with
  | None -> Lwt.return_unit
  | Some peer ->
    (match Peer.record_misbehavior peer score with
     | `Ok -> Lwt.return_unit
     | `Ban -> ban_peer pm peer_id ()
     | `DisconnectOnly -> remove_peer pm peer_id)

(* Get a misbehavior handler callback suitable for use from sync.ml etc.
   Usage: let handler = get_misbehavior_handler pm in handler peer_id score reason *)
let get_misbehavior_handler (pm : t) : misbehavior_handler =
  fun peer_id score reason ->
    record_peer_misbehavior pm peer_id score reason

(* ========== Stale peer eviction functions ========== *)
(* Reference: Bitcoin Core net_processing.cpp ConsiderEviction() *)

(** Get or create stale state for a peer *)
let get_stale_state (pm : t) (peer_id : int) : stale_peer_state =
  match Hashtbl.find_opt pm.stale_state peer_id with
  | Some state -> state
  | None ->
    let state = create_stale_state () in
    Hashtbl.replace pm.stale_state peer_id state;
    state

(** Called when we receive headers from a peer *)
let on_headers_received (pm : t) (peer_id : int) ~(new_best_height : int32) : unit =
  let state = get_stale_state pm peer_id in
  let now = Unix.gettimeofday () in
  state.last_header_time <- now;
  (* Reset chain sync state on successful header receipt *)
  state.chain_sync <- ChainSynced;
  (* Observed headers replace VERSION start_height (a hint, often a liar). *)
  match List.find_opt (fun p -> p.Peer.id = peer_id) pm.peers with
  | Some peer ->
    peer.best_height <-
      best_height_after_headers ~version_height:peer.Peer.best_height
        ~observed_height:new_best_height
  | None -> ()

(** Called when we receive a block from a peer *)
let on_block_received (pm : t) (peer_id : int) : unit =
  let state = get_stale_state pm peer_id in
  let now = Unix.gettimeofday () in
  state.block_stall.blocks_in_flight <- max 0 (state.block_stall.blocks_in_flight - 1);
  state.block_stall.stalling_since <- None;
  state.block_stall.last_block_time <- now;
  (* Also update the eviction tracking *)
  Hashtbl.replace pm.peer_last_block_time peer_id now

(** Assign blocks to download from a peer *)
let assign_blocks_to_peer (pm : t) (peer_id : int) ~(count : int) : unit =
  let state = get_stale_state pm peer_id in
  state.block_stall.blocks_in_flight <- state.block_stall.blocks_in_flight + count

(** Called when we send a ping to a peer *)
let on_ping_sent (pm : t) (peer_id : int) ~(nonce : int64) : unit =
  let state = get_stale_state pm peer_id in
  state.last_ping_nonce <- Some nonce;
  state.last_ping_sent <- Unix.gettimeofday ()

(** Called when we receive a pong from a peer. Returns true if nonce matched. *)
let on_pong_received (pm : t) (peer_id : int) ~(nonce : int64) : bool =
  let state = get_stale_state pm peer_id in
  match state.last_ping_nonce with
  | Some expected when expected = nonce ->
    state.last_ping_nonce <- None;
    state.last_pong_received <- Unix.gettimeofday ();
    true
  | _ -> false

(** Check headers timeout for a single peer. Returns Some reason if should disconnect. *)
let check_headers_timeout (pm : t) (peer : Peer.peer) ~(now : float) : string option =
  let state = get_stale_state pm peer.Peer.id in
  let our_height = Int32.to_int pm.our_height in
  let peer_height = Int32.to_int peer.Peer.best_height in

  (* Only check outbound peers that are behind our tip *)
  if peer.Peer.direction <> Peer.Outbound then
    None
  else if peer_height >= our_height then begin
    (* Peer is caught up, reset chain sync state *)
    state.chain_sync <- ChainSynced;
    None
  end else begin
    let time_since_header = now -. state.last_header_time in
    match state.chain_sync with
    | ChainSynced ->
      if time_since_header > Stale.headers_timeout then begin
        (* Start challenge: set 2-minute timeout for getheaders response *)
        state.chain_sync <- ChainWaitingForHeaders {
          timeout = now +. Stale.headers_response_time;
          sent_getheaders = true;
        };
        None  (* Will send getheaders, don't disconnect yet *)
      end else
        None
    | ChainWaitingForHeaders { timeout; _ } ->
      if now > timeout then
        (* Challenge timeout expired, disconnect *)
        Some StaleReason.headers_timeout
      else
        None
  end

(** Check if we need to send getheaders challenge to a peer *)
let needs_getheaders_challenge (pm : t) (peer_id : int) : bool =
  (* Suppress stale-tip getheaders during active header sync to avoid
     competing requests that confuse the sync loop *)
  if pm.header_sync_active then false
  else
  match Hashtbl.find_opt pm.stale_state peer_id with
  | Some state ->
    (match state.chain_sync with
     | ChainWaitingForHeaders { sent_getheaders = true; _ } -> true
     | _ -> false)
  | None -> false

(** Mark that getheaders was sent (called after sending) *)
let mark_getheaders_sent (pm : t) (peer_id : int) : unit =
  match Hashtbl.find_opt pm.stale_state peer_id with
  | Some state ->
    (match state.chain_sync with
     | ChainWaitingForHeaders s ->
       state.chain_sync <- ChainWaitingForHeaders { s with sent_getheaders = false }
     | _ -> ())
  | None -> ()

(** Check block stalling for a single peer. Returns Some reason if should disconnect. *)
let check_block_stalling (pm : t) (peer : Peer.peer) ~(now : float) : string option =
  let state = get_stale_state pm peer.Peer.id in
  let stall = state.block_stall in

  if stall.blocks_in_flight = 0 then begin
    (* No blocks in flight, clear stalling state *)
    stall.stalling_since <- None;
    None
  end else begin
    (* Calculate expected timeout based on blocks in flight *)
    let expected_time =
      float_of_int stall.blocks_in_flight *. Stale.block_stalling_timeout
    in
    let timeout = max expected_time Stale.block_stalling_timeout in
    let time_since_block = now -. stall.last_block_time in

    match stall.stalling_since with
    | None ->
      (* Check if we should start stalling timer *)
      if time_since_block > timeout then begin
        stall.stalling_since <- Some now;
        None  (* Just started stalling, don't disconnect yet *)
      end else
        None
    | Some stall_start ->
      let stall_duration = now -. stall_start in
      if stall_duration > Stale.block_stalling_max then
        (* Stalled too long, disconnect *)
        Some StaleReason.block_stalling
      else
        None
  end

(** Check ping timeout for a single peer. Returns Some reason if should disconnect. *)
let check_ping_timeout (pm : t) (peer_id : int) ~(now : float) : string option =
  let state = get_stale_state pm peer_id in
  match state.last_ping_nonce with
  | None -> None  (* No ping outstanding *)
  | Some _ ->
    let time_since_ping = now -. state.last_ping_sent in
    if time_since_ping > Stale.ping_timeout then
      Some StaleReason.ping_timeout
    else
      None

(** Get list of peers that are stalling block downloads (for reassignment) *)
let get_stalling_peers (pm : t) : Peer.peer list =
  let now = Unix.gettimeofday () in
  List.filter (fun peer ->
    match Hashtbl.find_opt pm.stale_state peer.Peer.id with
    | Some state ->
      (match state.block_stall.stalling_since with
       | Some stall_start ->
         let stall_duration = now -. stall_start in
         (* Stalling but not yet at max timeout *)
         stall_duration > Stale.block_stalling_timeout &&
         stall_duration < Stale.block_stalling_max
       | None -> false)
    | None -> false
  ) pm.peers

(** Get peers available for block download (not stalling) *)
let get_available_download_peers (pm : t) : Peer.peer list =
  List.filter (fun peer ->
    peer.Peer.state = Peer.Ready &&
    Peer.can_download_blocks_from peer &&
    (match Hashtbl.find_opt pm.stale_state peer.Peer.id with
     | Some state -> state.block_stall.stalling_since = None
     | None -> true)
  ) pm.peers

(* Core AddrInfo::GetChance (addrman.cpp:74): 0.01x if attempted in the last
   10 min, times 0.66 per failed attempt (capped at 8, so a failure is a
   deprioritisation, never a cliff). *)
let addr_select_rng = Random.State.make_self_init ()

let addr_select_chance ~(now : float) (info : peer_info) : float =
  let recent = if now -. info.last_attempt < 600.0 then 0.01 else 1.0 in
  recent *. (0.66 ** float_of_int (min info.failures 8))

(* Get candidate addresses for connection.

   Mirrors Core AddrMan::Select_ (addrman.cpp:693) as used by
   ThreadOpenConnections: each slot is drawn 50/50 from the TRIED side
   (addresses we have successfully connected to) or the NEW side, and within
   a side an entry is picked with probability proportional to GetChance.

   The previous implementation sorted the whole book lexicographically by
   (failures asc, last_connected desc).  For gossiped/addpeeraddress entries
   [last_connected] is the advertised nTime (≈ now), so never-attempted NEW
   entries outranked the TRIED addresses we had actually connected to, and a
   single failed re-dial buried a tried address behind every 0-failure NEW
   entry.  The loop dials serially at ~10 s per black-holed address, so on
   mainnet (16k NEW entries) the node sat at 0 peers after its outbound peers
   dropped at once, dialing only dead NEW addresses. *)
let get_connection_candidates (pm : t) (count : int) : peer_info list =
  let now = Unix.gettimeofday () in
  let candidates = Hashtbl.fold (fun _ info acc ->
    (* Filter: not banned, not too many failures, not recently tried, not connected,
       not already dialing, and not colliding with an active outbound netgroup *)
    if info.banned_until < now &&
       info.failures < pm.config.max_failures &&
       now -. info.last_attempt > pm.config.retry_delay &&
       not (List.exists (fun p -> p.Peer.addr = info.address) pm.peers) &&
       not (Hashtbl.mem pm.outbound_dialing (info.address, info.port)) &&
       not (would_violate_netgroup_diversity pm info.address)
    then info :: acc
    else acc
  ) pm.known_addrs [] in
  let is_tried info =
    (match info.table_status with InTried _ -> true | _ -> false)
    || info.last_success > 0.0
  in
  (* Weighted random order without replacement (Efraimidis-Spirakis): key =
     u^(1/w); the highest keys are an unbiased weighted sample. *)
  let weighted_order infos =
    List.map (fun info ->
      let w = addr_select_chance ~now info in
      (Random.State.float addr_select_rng 1.0 ** (1.0 /. w), info)) infos
    |> List.sort (fun (a, _) (b, _) -> compare b a)
    |> List.map snd
  in
  let tried, fresh = List.partition is_tried candidates in
  let rec pick n tried fresh acc =
    if n <= 0 then List.rev acc
    else match tried, fresh with
      | [], [] -> List.rev acc
      | t :: tr, [] -> pick (n - 1) tr [] (t :: acc)
      | [], f :: fr -> pick (n - 1) [] fr (f :: acc)
      | t :: tr, f :: fr ->
        if Random.State.bool addr_select_rng then pick (n - 1) tr fresh (t :: acc)
        else pick (n - 1) tried fr (f :: acc)
  in
  pick count (weighted_order tried) (weighted_order fresh) []

(* Bounded parallel outbound full-relay refill parameters.
   When full-relay outbound count drops below [max_outbound], we dial up to
   [min max_parallel_outbound_dials (max min_parallel_outbound_dials (needed * 2))]
   distinct-netgroup candidates concurrently so a single dead/slow candidate
   does not stall recovery below 8 peers, while [add_peer_internal] re-checks
   [max_outbound] after handshake so concurrent completions never overshoot. *)
let min_parallel_outbound_dials = 3
let max_parallel_outbound_dials = 8
let outbound_refill_interval = 2.0
let maintain_idle_interval = 10.0

let select_distinct_netgroup_candidates (pm : t) (limit : int) : peer_info list =
  if limit <= 0 then []
  else begin
    let seen_ng = Hashtbl.create 16 in
    Hashtbl.iter (fun (a, _) _kind ->
      Hashtbl.replace seen_ng (netgroup_of_with_pm pm a) ()
    ) pm.outbound_dialing;
    let raw = get_connection_candidates pm (max (limit * 8) 64) in
    let rec take n acc = function
      | [] -> List.rev acc
      | _ when n <= 0 -> List.rev acc
      | info :: rest ->
        let ng = netgroup_of_with_pm pm info.address in
        if Hashtbl.mem seen_ng ng then take n acc rest
        else begin
          Hashtbl.replace seen_ng ng ();
          take (n - 1) (info :: acc) rest
        end
    in
    take limit [] raw
  end

let trigger_outbound_refill (pm : t) : unit =
  if pm.running && pm.network_active && not (connect_only pm) then begin
    let needed = pm.config.max_outbound - active_outbound_count pm in
    if needed > 0 then begin
      let target_dials =
        min max_parallel_outbound_dials
          (max min_parallel_outbound_dials (needed * 2))
      in
      let in_flight = inflight_dial_count pm DialFullRelay in
      let to_launch = target_dials - in_flight in
      if to_launch > 0 then begin
        let batch = select_distinct_netgroup_candidates pm to_launch in
        List.iter (fun info ->
          let dial = add_peer pm info.address info.port in
          Lwt.async (fun () ->
            let open Lwt.Syntax in
            let* () = dial in
            if not pm.running then
              match List.find_opt (fun p ->
                p.Peer.addr = info.address && p.Peer.port = info.port) pm.peers
              with
              | Some p -> remove_peer pm p.Peer.id
              | None -> Lwt.return_unit
            else Lwt.return_unit)
        ) batch
      end
    end
  end

let trigger_block_relay_refill (pm : t) : unit =
  if pm.running && pm.network_active && not (connect_only pm) then begin
    let bro_needed =
      pm.config.max_block_relay_only - block_relay_only_count pm
    in
    if bro_needed > 0 then begin
      let target_dials =
        if active_outbound_count pm >= pm.config.max_outbound then
          min max_parallel_outbound_dials (bro_needed * 2)
        else
          bro_needed
      in
      let in_flight = inflight_dial_count pm DialBlockRelay in
      let to_launch = target_dials - in_flight in
      if to_launch > 0 then begin
        let batch = select_distinct_netgroup_candidates pm to_launch in
        List.iter (fun info ->
          let dial = add_block_relay_peer pm info.address info.port in
          Lwt.async (fun () ->
            let open Lwt.Syntax in
            let* () = dial in
            if not pm.running then
              match List.find_opt (fun p ->
                p.Peer.addr = info.address && p.Peer.port = info.port) pm.peers
              with
              | Some p -> remove_peer pm p.Peer.id
              | None -> Lwt.return_unit
            else Lwt.return_unit)
        ) batch
      end
    end
  end

(* ===================================================================
   P2P anti-eclipse: feeler connections + getaddr anti-DoS guards.

   Mirrors Bitcoin Core net.cpp ThreadOpenConnections FEELER branch
   (net.h:61 FEELER_INTERVAL=2min, net.h:75 MAX_FEELER_CONNECTIONS=1) and the
   net_processing.cpp getaddr guards (m_getaddr_recvd answer-once @4833;
   MAX_PCT_ADDR_TO_SEND=23 @188; inbound-addr token-bucket
   MAX_ADDR_RATE_PER_SECOND=0.1 + MAX_ADDR_PROCESSING_TOKEN_BUCKET=1000 @193).
   Modelled on the rustoshi template (89c6d7f); camlcoin already has a Core
   NEW/TRIED bucketed addrman (move_to_tried_table = Good()), so this is pure
   wiring on top of it.
   =================================================================== *)

(* Core net.h:61 — open ONE short-lived feeler every FEELER_INTERVAL to probe a
   NEW-table address; on a successful handshake the address is promoted
   NEW->TRIED, keeping TRIED fresh (the primary eclipse-attack mitigation). *)
let feeler_interval = 120.0
(* Core net.h:75 MAX_FEELER_CONNECTIONS = 1 — at most one feeler in flight. *)
let max_feeler_connections = 1
(* Core net_processing.cpp:188 MAX_PCT_ADDR_TO_SEND = 23. *)
let max_pct_addr_to_send = 23
(* Core net_processing.cpp:190 MAX_ADDR_TO_SEND = 1000. *)
let max_addr_to_send = 1000
(* Core net_processing.cpp:193 MAX_ADDR_RATE_PER_SECOND = 0.1 tokens/sec. *)
let max_addr_rate_per_second = 0.1
(* Core net_processing.cpp:197 MAX_ADDR_PROCESSING_TOKEN_BUCKET = MAX_ADDR_TO_SEND. *)
let max_addr_processing_token_bucket = 1000.0

(* Compute the getaddr 23%-cap over an addrman of [size] entries: the number of
   addresses we are willing to return in a single getaddr response.  Mirrors
   Core's GetAddr_ cap EXACTLY (addrman.cpp:797-804):
       nNodes = max_pct * nNodes / 100;   // integer FLOOR division
       nNodes = std::min(nNodes, max_addresses);
   Core uses C++ integer division (truncation toward zero = floor for the
   non-negative operands here) and applies NO minimum-of-1, so a tiny addrman
   below the 1/0.23≈4.35 threshold legitimately returns 0 (e.g. size=1..4 -> 0,
   size=5 -> 1).  We previously rounded UP (ceil via +99) and forced a floor of
   1, both of which diverged from Core; this is now a faithful integer floor. *)
let getaddr_cap (size : int) : int =
  if size <= 0 then 0
  else min (size * max_pct_addr_to_send / 100) max_addr_to_send

(* Number of addresses eligible to be shared in a getaddr response — the pool
   the 23%-cap is computed over.  Core shares from the whole addrman; we use the
   known_addrs size (new+tried union, the same set get_addr_dump walks). *)
let shareable_count (pm : t) : int =
  Hashtbl.length pm.known_addrs

(* Select an address FROM THE NEW TABLE for a feeler probe (Core
   addrman Select(newOnly=true), net.cpp ThreadOpenConnections FEELER branch).
   Feelers exist to confirm NEW-table addresses are reachable so the
   subsequent Good() promotes them NEW->TRIED.  We only consider addresses
   whose table_status is InNew, that are routable, not banned, not already
   connected, and not retried within the retry window.  Returns the chosen
   (addr, port) or None when the NEW table yields no candidate. *)
let select_for_feeler (pm : t) : (string * int) option =
  let now = Unix.gettimeofday () in
  let candidates = Hashtbl.fold (fun _ info acc ->
    match info.table_status with
    | InNew _ when
        info.banned_until < now &&
        is_routable info.address &&
        now -. info.last_attempt > pm.config.retry_delay &&
        not (Hashtbl.mem pm.outbound_dialing (info.address, info.port)) &&
        not (List.exists (fun p -> p.Peer.addr = info.address) pm.peers) ->
      info :: acc
    | _ -> acc
  ) pm.known_addrs [] in
  match candidates with
  | [] -> None
  | _ ->
    (* Pick uniformly at random from the NEW candidates (Core Select draws a
       random bucket/position).  csprng so the choice is not predictable. *)
    let n = List.length candidates in
    let info = List.nth candidates (Peer.csprng_int_range n) in
    Some (info.address, info.port)

(* Promote a feeler-probed address NEW->TRIED on a SUCCESSFUL handshake only
   (Core net.cpp:2816 addrman.Good() for feelers).  On a feeler FAILURE this
   is never called, so TRIED is left unchanged — the falsification guard.
   Reuses the existing move_to_tried_table (= Good()) so promotion goes through
   the same NEW->TRIED path the normal outbound-success path uses, then records
   the success bookkeeping on the known_addrs entry.  A feeler is short-lived
   and is NOT added to the outbound netgroup-diversity set. *)
let mark_feeler_success (pm : t) (addr : string) : unit =
  match Hashtbl.find_opt pm.known_addrs addr with
  | None -> ()
  | Some info ->
    let now = Unix.gettimeofday () in
    let tried_bucket = move_to_tried_table pm addr in
    Hashtbl.replace pm.known_addrs addr
      { info with
        last_connected = now;
        last_success = now;
        last_attempt = now;
        failures = 0;
        table_status = InTried tried_bucket }

(* Refill a peer's inbound-addr token bucket and consume up to [requested]
   tokens, returning how many addresses may be admitted (Core ProcessAddrs
   token-bucket, net_processing.cpp:5644-5671).  The bucket refills at
   MAX_ADDR_RATE_PER_SECOND tokens/sec since the last addr message, capped at
   MAX_ADDR_PROCESSING_TOKEN_BUCKET; each admitted address costs one token; once
   the bucket drops below 1.0 the remaining addresses are dropped (we hold no
   Addr-permission peers, so all inbound addr traffic is rate-limited, matching
   Core's default).  A peer with no prior state starts at bucket = 1.0. *)
let take_addr_tokens (pm : t) (peer_id : int) (requested : int) : int =
  let now = Unix.gettimeofday () in
  let (bucket, last_ts) =
    match Hashtbl.find_opt pm.addr_token peer_id with
    | Some (b, ts) -> (b, ts)
    | None -> (1.0, now)
  in
  (* Refill (skip when already at/above the soft cap, matching Core's
     "don't increment if already full" guard). *)
  let bucket =
    if bucket < max_addr_processing_token_bucket then begin
      let elapsed = Float.max (now -. last_ts) 0.0 in
      let increment = elapsed *. max_addr_rate_per_second in
      Float.min (bucket +. increment) max_addr_processing_token_bucket
    end else bucket
  in
  (* Admit up to floor(bucket) addresses, bounded by the request size. *)
  let admit = min (int_of_float (Float.floor bucket)) (max requested 0) in
  let bucket = bucket -. float_of_int admit in
  Hashtbl.replace pm.addr_token peer_id (bucket, now);
  admit

(* Open at most one short-lived feeler connection (Core net.cpp
   ThreadOpenConnections FEELER branch).  Selects a NEW-table address (the
   addresses a feeler exists to probe), dials it, completes the handshake, and
   on SUCCESS promotes the address NEW->TRIED (mark_feeler_success -> Good())
   then disconnects immediately; on FAILURE nothing is promoted, so TRIED stays
   unchanged (the falsification guard).

   A feeler is OFF the full-outbound budget: it does NOT count toward
   max_outbound / max_block_relay_only and is NOT inserted into the outbound
   netgroup-diversity set — it is a short-lived probe that disconnects right
   after the handshake.  Bounded to MAX_FEELER_CONNECTIONS = 1 in flight and
   gated to once per FEELER_INTERVAL = 120s.  No-ops under --connect pinning
   (addrman-driven dialing is disabled) and when the NEW table is empty. *)
let maybe_open_feeler (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  (* Network-active gate (Core net.cpp:3219 — the feeler branch checks
     fNetworkActive too): a feeler is a NEW outbound establishment, so hold it
     off while networking is disabled. *)
  if not pm.network_active then Lwt.return_unit
  (* --connect pinning: no addrman-driven outbound, so no feeler. *)
  else if connect_only pm then Lwt.return_unit
  (* Bound: at most MAX_FEELER_CONNECTIONS in flight. *)
  else if pm.feeler_in_flight >= max_feeler_connections then Lwt.return_unit
  (* Gate: at most one feeler per FEELER_INTERVAL. *)
  else if now -. pm.last_feeler < feeler_interval then Lwt.return_unit
  else begin
    match select_for_feeler pm with
    | None -> Lwt.return_unit
    | Some (addr, port) ->
      pm.last_feeler <- now;
      pm.feeler_in_flight <- pm.feeler_in_flight + 1;
      (* Record the attempt so a never-answering NEW entry ages out. *)
      (match Hashtbl.find_opt pm.known_addrs addr with
       | Some info ->
         Hashtbl.replace pm.known_addrs addr { info with last_attempt = now }
       | None -> ());
      let peer_ref = ref None in
      Lwt.finalize
        (fun () ->
          Lwt.catch
            (fun () ->
              Log.debug (fun m -> m "Making feeler connection to %s:%d" addr port);
              let* peer = Peer.connect_outbound_negotiated
                ~network:pm.network ~addr ~port ~id:pm.next_peer_id
                ~our_height:pm.our_height
                ~proxy_config:(Some pm.config.proxy_config) () in
              pm.next_peer_id <- pm.next_peer_id + 1;
              peer_ref := Some peer;
              (* Handshake SUCCESS: promote NEW->TRIED, then disconnect.
                 The feeler is never added to pm.peers / netgroup diversity —
                 it is a probe that tears down immediately. *)
              mark_feeler_success pm addr;
              Log.debug (fun m ->
                m "Feeler to %s handshook; promoted NEW->TRIED, disconnecting" addr);
              Lwt.catch (fun () -> Peer.disconnect peer) (fun _ -> Lwt.return_unit))
            (fun exn ->
              (* Handshake / connect FAILURE: do NOT call Good(); TRIED stays
                 unchanged.  Record the failure on the addrman entry. *)
              Log.debug (fun m ->
                m "Feeler to %s:%d failed: %s" addr port (Printexc.to_string exn));
              (match Hashtbl.find_opt pm.known_addrs addr with
               | Some info ->
                 Hashtbl.replace pm.known_addrs addr
                   { info with failures = info.failures + 1; last_attempt = now }
               | None -> ());
              (match !peer_ref with
               | Some peer ->
                 Lwt.catch (fun () -> Peer.disconnect peer) (fun _ -> Lwt.return_unit)
               | None -> Lwt.return_unit)))
        (fun () ->
          pm.feeler_in_flight <- pm.feeler_in_flight - 1;
          Lwt.return_unit)
  end

(* Read-only dump of every known address (addrman new+tried union), as a
   [peer_info] list.  Backs the getnodeaddresses RPC, which is a read-only
   addrman dump (Bitcoin Core net.cpp:911-970,
   CConnman::GetAddressesUnsafe).  Order is whatever Hashtbl.fold yields;
   the RPC caller is responsible for any shuffle/limit semantics. *)
let get_addr_dump (pm : t) : peer_info list =
  Hashtbl.fold (fun _addr info acc -> info :: acc) pm.known_addrs []

(* Core-shaped addrman injector backing the addpeeraddress RPC
   (Bitcoin Core net.cpp:972-1024).  Inserts {address, port, services} into
   the known-address table with nTime = now (Core sets address.nTime =
   Now()).  Returns [true] when the address was newly added, mirroring
   AddrMan::Add returning whether a fresh entry was created.  Non-routable
   addresses (loopback / RFC1918 / etc.) are dropped exactly as Core's
   AddrMan::AddSingle rejects them, in which case this returns [false].
   An address already present is a no-op that returns [false] (Core's Add
   returns false when the entry already exists and only nTime/services were
   refreshed). *)
let add_peer_address (pm : t) ~(address : string) ~(port : int)
    ~(services : int64) ?(tried : bool = false) () : bool =
  if Hashtbl.mem pm.known_addrs address then false
  else if not (is_routable address) then false
  else begin
    let bucket = add_to_new_table pm address in
    if bucket < 0 then false
    else begin
      let now = Unix.gettimeofday () in
      (* When [tried] is requested, immediately move the freshly-added entry
         from the new table to the tried table.  Mirrors Bitcoin Core's
         addpeeraddress (net.cpp:1015-1021): after AddrMan::Add succeeds, a
         [tried] request calls AddrMan::Good to promote the address to the
         tried table.  We record the resulting [table_status] so the
         getaddrmaninfo per-network new/tried split reflects the move. *)
      let table_status =
        if tried then InTried (move_to_tried_table pm address)
        else InNew bucket
      in
      Hashtbl.replace pm.known_addrs address
        { address;
          port;
          services;
          last_connected = now;   (* Core: address.nTime = Now() *)
          last_attempt = 0.0;
          last_success = 0.0;
          failures = 0;
          banned_until = 0.0;
          source = Manual;
          table_status };
      true
    end
  end

(* Send a message to all ready peers *)
(* Fan a send out to [peers] WITHOUT making the caller wait on any of them
   (Core never blocks one peer's processing on another's socket).  Each send
   is independent; a failed/stalled one disconnects that peer (see Peer.send_encoded). *)
let send_detached (peers : Peer.peer list) (msg_for : Peer.peer -> P2p.message_payload option) : unit =
  List.iter (fun peer ->
    match msg_for peer with
    | None -> ()
    | Some msg ->
      Lwt.async (fun () ->
        Lwt.catch (fun () -> Peer.send_message peer msg)
          (fun _exn -> Lwt.return_unit))
  ) peers

let broadcast (pm : t) (payload : P2p.message_payload) : unit Lwt.t =
  send_detached (get_ready_peers pm) (fun _ -> Some payload);
  Lwt.return_unit

(* Send a message to a specific peer. Best-effort: failures are LOGGED but
   not reported (the unit return means callers structurally cannot check —
   request-tracking callers must handle their own sends, #74). *)
let send_to_peer (pm : t) (peer_id : int) (payload : P2p.message_payload) : unit Lwt.t =
  match List.find_opt (fun p -> p.Peer.id = peer_id) pm.peers with
  | None ->
    Printf.eprintf "[peerman] send_to_peer: unknown peer %d — message dropped\n%!" peer_id;
    Lwt.return_unit
  | Some peer ->
    Lwt.catch
      (fun () -> Peer.send_message peer payload)
      (fun exn ->
        Printf.eprintf "[peerman] send_to_peer: send to peer %d failed: %s\n%!"
          peer_id (Printexc.to_string exn);
        Lwt.return_unit)

(* Announce a new block to all connected peers, respecting send_headers (BIP-130).
   Peers that opted in via sendheaders receive the header directly;
   others receive an inv containing the block hash. *)
let announce_block (pm : t) (header : Types.block_header) (hash : Types.hash256) : unit Lwt.t =
  send_detached (get_ready_peers pm) (fun peer ->
    if peer.Peer.send_headers then Some (P2p.HeadersMsg [header])
    else Some (P2p.InvMsg [{ P2p.inv_type = P2p.InvBlock; hash }]));
  Lwt.return_unit

(* Announce a new transaction to all connected peers via inv.
   Uses inventory trickling: transactions are queued per-peer and sent
   on a Poisson-distributed schedule (5s average for inbound, 2s for outbound).
   This improves privacy and reduces bandwidth. *)
let announce_tx (pm : t) ~(txid : Types.hash256) ~(wtxid : Types.hash256)
    ~(fee_rate : int64) ?(tx : Types.transaction option = None)
    ?(except_id : int option) () : unit Lwt.t =
  let ready = get_ready_peers pm in
  List.iter (fun peer ->
    if Some peer.Peer.id <> except_id then
    (* BIP-37: if this peer has a bloom filter loaded, only announce the tx
       if it matches the filter (IsRelevantAndUpdate).  Mirrors Core's
       net_processing.cpp PeerHasFilter + IsRelevantAndUpdate gate.
       If no tx is provided (backwards-compat callers), skip the filter check
       and always announce (conservative: no false negatives). *)
    let passes_bloom =
      match peer.Peer.bloom_filter, tx with
      | None, _ -> true                    (* no filter: always announce *)
      | Some _, None -> true               (* filter present but no tx object: conserve *)
      | Some f, Some transaction ->
        let txid_bytes = Cstruct.to_bytes txid in
        Bloom.is_relevant_and_update f transaction txid_bytes
    in
    if passes_bloom then begin
      (* Create inv entry with fee rate for feefilter check in queue_inv *)
      let entry =
        if peer.Peer.wtxid_relay then
          Peer.make_tx_inv ~witness:true wtxid fee_rate
        else
          Peer.make_tx_inv ~witness:false txid fee_rate
      in
      Peer.queue_inv peer entry  (* queue_inv handles feefilter filtering *)
    end
  ) ready;
  Lwt.return_unit

(* Check if a 16-byte address is an IPv4-mapped IPv6 address (::ffff:x.x.x.x) *)
let is_ipv4_mapped (addr : Cstruct.t) : bool =
  (* First 10 bytes must be 0x00, bytes 10-11 must be 0xFF *)
  let ok = ref true in
  for i = 0 to 9 do
    if Cstruct.get_uint8 addr i <> 0x00 then ok := false
  done;
  if Cstruct.get_uint8 addr 10 <> 0xFF then ok := false;
  if Cstruct.get_uint8 addr 11 <> 0xFF then ok := false;
  !ok

(* Check if all 16 bytes of the address are zero (unspecified address) *)
let is_unspecified (addr : Cstruct.t) : bool =
  let ok = ref true in
  for i = 0 to 15 do
    if Cstruct.get_uint8 addr i <> 0 then ok := false
  done;
  !ok

(* Format a 16-byte network address field as a string.
   IPv4-mapped -> "x.x.x.x", native IPv6 -> "x:x:x:x:x:x:x:x",
   unspecified (all zeros) -> None *)
let format_address (addr : Cstruct.t) : string option =
  if is_unspecified addr then
    None
  else if is_ipv4_mapped addr then
    Some (Printf.sprintf "%d.%d.%d.%d"
      (Cstruct.get_uint8 addr 12)
      (Cstruct.get_uint8 addr 13)
      (Cstruct.get_uint8 addr 14)
      (Cstruct.get_uint8 addr 15))
  else
    (* Native IPv6: format as 8 groups of 16-bit hex values *)
    let groups = Array.init 8 (fun i ->
      Cstruct.BE.get_uint16 addr (i * 2)
    ) in
    Some (Printf.sprintf "%x:%x:%x:%x:%x:%x:%x:%x"
      groups.(0) groups.(1) groups.(2) groups.(3)
      groups.(4) groups.(5) groups.(6) groups.(7))

(* Handle incoming addr message with rate limiting and validation *)
let handle_addr (pm : t) (peer : Peer.peer) (addrs : (int32 * Types.net_addr) list) : unit =
  let now = Unix.gettimeofday () in
  let peer_key = Printf.sprintf "%s:%d" peer.Peer.addr peer.Peer.port in
  let addr_window = 86400.0 in  (* 24-hour window *)
  let max_addrs_per_day = 1000 in
  (* Get or initialize rate limit state for this peer *)
  let (count, window_start) =
    match Hashtbl.find_opt pm.addr_rate peer_key with
    | Some (c, ws) ->
      if now -. ws > addr_window then
        (* Window expired, reset *)
        (0, now)
      else
        (c, ws)
    | None -> (0, now)
  in
  let remaining = max_addrs_per_day - count in
  (* Core inbound-addr token-bucket (net_processing.cpp:5644-5671): refill by
     elapsed*0.1 capped at 1000, then admit at most floor(bucket) addresses and
     drop the rest.  Layered on top of the coarse 24h window; the per-message
     token bucket is the faithful Core mechanism (MAX_ADDR_RATE_PER_SECOND). *)
  let n_addrs = List.length addrs in
  let token_admit = take_addr_tokens pm peer.Peer.id n_addrs in
  if token_admit < n_addrs then
    Log.debug (fun m -> m "addr rate-limit (token bucket): dropped %d of %d \
      addrs from peer %d" (n_addrs - token_admit) n_addrs peer.Peer.id);
  if remaining <= 0 then begin
    (* Rate limit exceeded, ignore all addresses *)
    Log.info (fun m -> m "Addr rate limit exceeded for peer %d (%s)"
      peer.Peer.id peer.Peer.addr);
    ()
  end else begin
    (* Admit min(token-bucket allowance, 24h-window remaining) addresses. *)
    let quota = min remaining token_admit in
    let to_process = if List.length addrs > quota then
      List.filteri (fun i _ -> i < quota) addrs
    else
      addrs
    in
    let processed = ref 0 in
    (* Core net_processing.cpp:5678-5680: clamp nTime that is pre-2001
       (nTime <= 100000000) OR more than 10 minutes in the future to
       (now - 5 * 24 * 60 * 60).  We do NOT skip out-of-range timestamps;
       we clamp them before storing.  "now - 5 days" is the sentinel Core
       uses so the address sorts as "seen recently but not today". *)
    let clamp_timestamp ts_float =
      if ts_float <= 100_000_000.0 || ts_float > now +. 600.0 then
        now -. (5.0 *. 86400.0)
      else
        ts_float
    in
    List.iter (fun (ts, addr) ->
      (* Extract address from 16-byte network address field *)
      match format_address addr.Types.addr with
      | None -> ()  (* Unspecified address, skip *)
      | Some ip_str ->
      let ts_float = clamp_timestamp (Int32.to_float ts) in
      (* Self-address filtering: don't store our own listening address *)
      if (match pm.listen_addr with
               | Some our_addr -> ip_str = our_addr
               | None -> false)
         || is_local_ip_string pm ip_str then
        ()  (* Skip our own address *)
      (* Routability filter (W104 G18): reject private/loopback/non-routable addrs *)
      else if not (is_routable ip_str) then
        ()  (* Non-routable address — skip, mirroring Core AddrMan::AddSingle *)
      else if not (Hashtbl.mem pm.known_addrs ip_str) then begin
        (* Add to new table bucket; returns -1 for non-routable (already
           guarded above, but defensive in case of direct calls) *)
        let bucket = add_to_new_table pm ip_str in
        if bucket >= 0 then begin
          Hashtbl.replace pm.known_addrs ip_str
            { address = ip_str;
              port = addr.port;
              services = addr.services;
              last_connected = ts_float;
              last_attempt = 0.0;
              last_success = 0.0;
              failures = 0;
              banned_until = 0.0;
              source = Addr;
              table_status = InNew bucket };
          incr processed
        end
      end
    ) to_process;
    (* Update rate limit counter *)
    Hashtbl.replace pm.addr_rate peer_key (count + !processed, window_start)
  end

(* Handle addrv2 messages (BIP155) — extract IPv4 addresses and add to known_addrs *)
let handle_addrv2 (pm : t) (peer : Peer.peer) (entries : P2p.addrv2_addr list) : unit =
  (* Core inbound-addr token-bucket (G12 fix): addrv2 is rate-limited exactly
     like legacy addr — refill elapsed*0.1 capped 1000, admit floor(bucket),
     drop the rest (net_processing.cpp:5644-5671). *)
  let n_entries = List.length entries in
  let token_admit = take_addr_tokens pm peer.Peer.id n_entries in
  if token_admit < n_entries then
    Log.debug (fun m -> m "addrv2 rate-limit (token bucket): dropped %d of %d \
      addrs from peer %d" (n_entries - token_admit) n_entries peer.Peer.id);
  let entries =
    if n_entries > token_admit then List.filteri (fun i _ -> i < token_admit) entries
    else entries
  in
  let now = Unix.gettimeofday () in
  (* Core net_processing.cpp:5678-5680: same nTime clamp applies to addrv2.
     Pre-2001 (<=100000000) or >10-minutes-future → now - 5 days. *)
  let clamp_timestamp ts_float =
    if ts_float <= 100_000_000.0 || ts_float > now +. 600.0 then
      now -. (5.0 *. 86400.0)
    else
      ts_float
  in
  List.iter (fun (entry : P2p.addrv2_addr) ->
    match entry.v2_network_id with
    | P2p.Addrv2_IPv4 when Cstruct.length entry.v2_addr = 4 ->
      let ip_str = Printf.sprintf "%d.%d.%d.%d"
        (Cstruct.get_uint8 entry.v2_addr 0)
        (Cstruct.get_uint8 entry.v2_addr 1)
        (Cstruct.get_uint8 entry.v2_addr 2)
        (Cstruct.get_uint8 entry.v2_addr 3) in
      (* Routability filter (W104 G18); never store our own address. *)
      if not (is_routable ip_str) || is_local_ip_string pm ip_str then ()
      else if not (Hashtbl.mem pm.known_addrs ip_str) then begin
        let bucket = add_to_new_table pm ip_str in
        if bucket >= 0 then
          let ts_float = clamp_timestamp (Int32.to_float entry.v2_time) in
          Hashtbl.replace pm.known_addrs ip_str
            { address = ip_str;
              port = entry.v2_port;
              services = entry.v2_services;
              last_connected = ts_float;
              last_attempt = 0.0;
              last_success = 0.0;
              failures = 0;
              banned_until = 0.0;
              source = Addr;
              table_status = InNew bucket }
      end
    | _ -> ()  (* Skip non-IPv4 for now *)
  ) entries

(* Relay addresses to up to 2 random connected peers, excluding source *)
let relay_addr_to_random_peers (pm : t) (source : Peer.peer) : unit =
  let candidates = List.filter (fun p ->
    p.Peer.id <> source.Peer.id && p.Peer.state = Peer.Ready
  ) pm.peers in
  if candidates = [] then ()
  else begin
    (* Shuffle and pick up to 2 *)
    let shuffled = List.sort (fun _ _ -> Random.int 3 - 1) candidates in
    let targets = match shuffled with
      | a :: b :: _ -> [a; b]
      | [a] -> [a]
      | [] -> [] in
    (* Build addr message from up to 10 known addresses *)
    let now = Int32.of_float (Unix.gettimeofday ()) in
    let addrs = Hashtbl.fold (fun _k info acc ->
      if List.length acc >= 10 then acc
      else begin
        let addr_bytes = Cstruct.create 16 in
        let parts = String.split_on_char '.' info.address in
        if List.length parts = 4 then begin
          for i = 0 to 9 do Cstruct.set_uint8 addr_bytes i 0 done;
          Cstruct.set_uint8 addr_bytes 10 0xFF;
          Cstruct.set_uint8 addr_bytes 11 0xFF;
          List.iteri (fun i s ->
            try Cstruct.set_uint8 addr_bytes (12 + i) (int_of_string s)
            with _ -> ()
          ) parts;
          let net_addr : Types.net_addr = {
            services = 1L;
            addr = addr_bytes;
            port = info.port;
          } in
          (now, net_addr) :: acc
        end else acc
      end
    ) pm.known_addrs [] in
    if addrs <> [] then begin
      let msg = P2p.AddrMsg addrs in
      List.iter (fun peer ->
        Lwt.async (fun () ->
          Lwt.catch
            (fun () -> Peer.send_message peer msg)
            (fun _exn -> Lwt.return_unit))
      ) targets
    end
  end

(* Encode a known-address IPv4 string into a 16-byte IPv4-mapped IPv6 net_addr,
   for legacy addr responses.  Returns None for non-dotted-quad strings. *)
let net_addr_of_known (info : peer_info) : Types.net_addr option =
  let parts = String.split_on_char '.' info.address in
  if List.length parts <> 4 then None
  else begin
    let addr_bytes = Cstruct.create 16 in
    for i = 0 to 9 do Cstruct.set_uint8 addr_bytes i 0 done;
    Cstruct.set_uint8 addr_bytes 10 0xFF;
    Cstruct.set_uint8 addr_bytes 11 0xFF;
    let ok = ref true in
    List.iteri (fun i s ->
      match int_of_string_opt s with
      | Some b when b >= 0 && b <= 255 -> Cstruct.set_uint8 addr_bytes (12 + i) b
      | _ -> ok := false
    ) parts;
    if !ok then Some { Types.services = info.services; addr = addr_bytes; port = info.port }
    else None
  end

(* Build the capped list of shareable addresses for a getaddr response.  The
   response is capped at min(MAX_ADDR_TO_SEND, floor(0.23 * addrman_size)) (Core
   MAX_PCT_ADDR_TO_SEND, integer floor — addrman.cpp:800).  The pool is the
   known_addrs union (new+tried), the
   same set get_addr_dump walks; the getnodeaddresses RPC dump path stays
   uncapped (byte-exact, a separate closed axis). *)
let getaddr_shareable (pm : t) : peer_info list =
  let cap = getaddr_cap (shareable_count pm) in
  if cap <= 0 then []
  else begin
    let all = Hashtbl.fold (fun _ info acc -> info :: acc) pm.known_addrs [] in
    (* Take up to [cap] (Core GetAddr_ draws a random subset; we take a prefix —
       the cap is what matters for the anti-DoS guard). *)
    List.filteri (fun i _ -> i < cap) all
  end

(* Respond to an inbound peer's GETADDR (Core net_processing.cpp:4816-4849).
   Two anti-DoS guards apply:
   - INBOUND-ONLY: only inbound connections are answered.  Answering outbound
     getaddr enables an addr-stamping fingerprint attack; Core returns early for
     non-inbound (net_processing.cpp:4821).
   - ANSWER-ONCE (m_getaddr_recvd): only the FIRST getaddr per connection is
     answered; repeats are ignored.
   The response itself is capped at the 23% MAX_PCT_ADDR_TO_SEND limit. *)
let handle_getaddr (pm : t) (peer : Peer.peer) : unit Lwt.t =
  (* Core net_processing.cpp:4821: ignore getaddr from non-inbound peers. *)
  if peer.Peer.direction <> Peer.Inbound then begin
    Log.debug (fun m -> m "Ignoring getaddr from outbound peer %d" peer.Peer.id);
    Lwt.return_unit
  end
  (* Core m_getaddr_recvd: answer at most once per connection. *)
  else if (match Hashtbl.find_opt pm.getaddr_recvd peer.Peer.id with
           | Some true -> true | _ -> false) then begin
    Log.debug (fun m -> m "Ignoring repeated getaddr from peer %d" peer.Peer.id);
    Lwt.return_unit
  end else begin
    Hashtbl.replace pm.getaddr_recvd peer.Peer.id true;
    let shareable = getaddr_shareable pm in
    if shareable = [] then Lwt.return_unit
    else begin
      let now = Int32.of_float (Unix.gettimeofday ()) in
      Lwt.catch
        (fun () ->
          if peer.Peer.sendaddrv2 then begin
            let entries = List.filter_map (fun info ->
              match net_addr_of_known info with
              | None -> None
              | Some _ ->
                let parts = String.split_on_char '.' info.address in
                if List.length parts <> 4 then None
                else begin
                  let addr_bytes = Cstruct.create 4 in
                  let ok = ref true in
                  List.iteri (fun i s ->
                    match int_of_string_opt s with
                    | Some b when b >= 0 && b <= 255 -> Cstruct.set_uint8 addr_bytes i b
                    | _ -> ok := false) parts;
                  if !ok then Some {
                    P2p.v2_time = now;
                    v2_services = info.services;
                    v2_network_id = P2p.Addrv2_IPv4;
                    v2_addr = addr_bytes;
                    v2_port = info.port } else None
                end
            ) shareable in
            if entries = [] then Lwt.return_unit
            else Peer.send_message peer (P2p.Addrv2Msg entries)
          end else begin
            let addrs = List.filter_map (fun info ->
              match net_addr_of_known info with
              | None -> None
              | Some na -> Some (now, na)
            ) shareable in
            if addrs = [] then Lwt.return_unit
            else Peer.send_message peer (P2p.AddrMsg addrs)
          end)
        (fun _exn -> Lwt.return_unit)
    end
  end

(* Build block locator hashes for getheaders/getblocks.
   Returns hashes from tip backwards to genesis, using exponential stepping.
   First 10 entries are sequential, then step doubles. Always ends with genesis. *)
let build_locator (db : Storage.ChainDB.t) (tip_height : int) : Types.hash256 list =
  let result = ref [] in
  let step = ref 1 in
  let height = ref tip_height in
  let count = ref 0 in
  (* Walk backwards from tip, collecting hashes *)
  while !height >= 0 do
    (match Storage.ChainDB.get_hash_at_height db !height with
     | Some hash ->
       result := hash :: !result;
       incr count
     | None -> ());
    (* After first 10 entries, double the step *)
    if !count >= 10 then
      step := !step * 2;
    height := !height - !step
  done;
  (* Always include genesis if not already included *)
  (match Storage.ChainDB.get_hash_at_height db 0 with
   | Some hash ->
     if not (List.exists (fun h -> Cstruct.equal h hash) !result) then
       result := hash :: !result
   | None -> ());
  (* Result was built in reverse (prepending), so reverse to get tip first *)
  List.rev !result

(* Locator for outgoing getheaders (stale-tip poll, ConsiderEviction
   challenge). Core GetLocator(pindexBestHeader): never the height-index
   row at our_height, which is what looped 2000-known replies at 967188. *)
let getheaders_locator (pm : t) : Types.hash256 list =
  match pm.locator_builder with
  | Some f -> f ()
  | None ->
    (match pm.db with
     | Some db ->
       let hh = Int32.to_int pm.header_height in
       let bh = Int32.to_int pm.our_height in
       build_locator db (if hh > bh then hh else bh)
     | None -> [])

(* Locator for the ConsiderEviction getheaders challenge. Core sends
   GetLocator(m_chain_sync.m_work_header->pprev) (net_processing.cpp
   ConsiderEviction), NOT a locator headed by our tip: a peer that has our
   tip then answers with at least that tip header, which raises its best
   known block and clears the challenge. Headed by our tip, an in-sync
   peer's FindForkInGlobalIndex lands on the tip itself and the reply is an
   EMPTY headers message, which proves nothing, so the peer was evicted
   two minutes later. Mainnet 2026-11-07/08: 75 outbound peers evicted
   this way in 24 h, up to 10 at once.

   m_work_header is the ACTIVE (validated) tip, our_height here, while
   getheaders_locator is headed by the best HEADER (header_height), which
   can lead the block tip while a block is being fetched or connected.
   The first entries of that locator are one per height (header_height,
   header_height-1, ..., at least 10 of them, Sync.build_locator_from_entry
   and build_locator above), so skipping header_height - our_height + 1
   entries starts it at height our_height-1: the parent of our block tip
   whenever the best header extends the active chain. The skip is capped
   at 10 so it never leaves the single-step prefix; if the header tip is
   more than 9 blocks ahead, the locator still starts above our block tip
   (as before this fix). A genesis-only locator is kept as is. *)
let challenge_locator (pm : t) : Types.hash256 list =
  let ahead =
    Int32.to_int pm.header_height - Int32.to_int pm.our_height
  in
  let skip = 1 + max 0 (min 9 ahead) in
  let rec drop n = function
    | _ :: (_ :: _ as rest) when n > 0 -> drop (n - 1) rest
    | l -> l
  in
  drop skip (getheaders_locator pm)

(** Check all peers for staleness and disconnect stale ones.
    Returns list of (peer_id, reason) for peers that were disconnected. *)
let check_stale_peers (pm : t) : (int * string) list Lwt.t =
  (* Completely skip stale checks during header sync to prevent competing
     getheaders that confuse the sync loop *)
  if pm.header_sync_active then Lwt.return []
  else
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  let disconnected = ref [] in

  (* Check each peer for staleness *)
  let* () = Lwt_list.iter_s (fun peer ->
    if peer.Peer.state <> Peer.Ready then
      Lwt.return_unit
    else begin
      let disconnect_reason = ref None in

      (* Check headers timeout (outbound only) *)
      (match check_headers_timeout pm peer ~now with
       | Some reason -> disconnect_reason := Some reason
       | None -> ());

      (* Check block stalling *)
      if !disconnect_reason = None then
        (match check_block_stalling pm peer ~now with
         | Some reason ->
           (* Score misbehavior for stalling block downloads (+50) *)
           ignore (Peer.record_misbehavior peer Peer.misbehavior_block_download_stall);
           disconnect_reason := Some reason
         | None -> ());

      (* Check ping timeout *)
      if !disconnect_reason = None then
        (match check_ping_timeout pm peer.Peer.id ~now with
         | Some reason -> disconnect_reason := Some reason
         | None -> ());

      (* Disconnect if stale *)
      match !disconnect_reason with
      | Some reason ->
        Log.info (fun m -> m "Evicting stale peer %d (%s): %s"
          peer.Peer.id peer.Peer.addr reason);
        disconnected := (peer.Peer.id, reason) :: !disconnected;
        remove_peer pm peer.Peer.id
      | None ->
        (* Send getheaders challenge if needed *)
        if needs_getheaders_challenge pm peer.Peer.id then begin
          let getheaders = P2p.GetheadersMsg {
            version = 70016l;
            locator_hashes = challenge_locator pm;
            hash_stop = Types.zero_hash;
          } in
          (* #74 (2026-08-27): mark the challenge as sent ONLY when the
             send actually succeeded. The old code marked it after a
             SWALLOWED exception, consuming the ChainWaitingForHeaders
             latch for a getheaders that never left the process — which
             disarmed the Core ConsiderEviction stale-tip challenge for
             that peer forever, with zero log. *)
          Lwt.catch
            (fun () ->
               let* () = Peer.send_message peer getheaders in
               mark_getheaders_sent pm peer.Peer.id;
               Lwt.return_unit)
            (fun exn ->
               Printf.eprintf
                 "[peerman] stale-tip challenge getheaders to peer %d DROPPED: %s — challenge stays armed\n%!"
                 peer.Peer.id (Printexc.to_string exn);
               Lwt.return_unit)
        end else
          Lwt.return_unit
    end
  ) pm.peers in

  Lwt.return !disconnected

(** Start the periodic stale peer check timer (every 45 seconds) *)
let start_stale_check_timer (pm : t) : unit =
  if pm.stale_check_running then ()
  else begin
    pm.stale_check_running <- true;
    let rec loop () =
      if not pm.running || not pm.stale_check_running then
        Lwt.return_unit
      else begin
        let open Lwt.Syntax in
        let* () = Lwt_unix.sleep Stale.stale_check_interval in
        let* _disconnected = check_stale_peers pm in
        loop ()
      end
    in
    Lwt.async loop
  end

(** Stop the periodic stale peer check timer *)
let stop_stale_check_timer (pm : t) : unit =
  pm.stale_check_running <- false

(* ============================================================================
   ASMap health-check periodic task (every 3600 s).
   Reference: bitcoin-core/src/net.h  ASMAP_HEALTH_CHECK_INTERVAL (24h)
              bitcoin-core/src/net.cpp CConnman::Start() — run once at startup
              then schedule every interval.
   Camlcoin mirrors the pattern but uses a shorter 1-hour interval so operators
   get timely visibility without waiting 24 h.
   Only runs when asmap is active (Asmap.using_asmap).
   ============================================================================ *)

(** Interval between ASMap health-check runs (seconds). *)
let asmap_health_check_interval = 3600.0

(** Collect all known IPv4 addresses from known_addrs as dotted-quad strings. *)
let collect_clearnet_addrs (pm : t) : string list =
  Hashtbl.fold (fun addr _info acc ->
    (* Include only addresses that look like IPv4 dotted-quad; skip hostnames. *)
    match String.split_on_char '.' addr with
    | [_; _; _; _] -> addr :: acc
    | _             -> acc
  ) pm.known_addrs []

(** Run a single ASMap health-check against the current known-address table. *)
let run_asmap_health_check (pm : t) : unit =
  let clearnet = collect_clearnet_addrs pm in
  let _result = Asmap.asmap_health_check pm.net_group_manager clearnet in
  ()

(** Start the periodic ASMap health-check timer (every 3600 s).
    Mirrors CConnman::Start(): run once immediately, then schedule. *)
let start_asmap_health_check_timer (pm : t) : unit =
  if not (Asmap.using_asmap pm.net_group_manager) then ()
  else begin
    (* Run once at startup. *)
    run_asmap_health_check pm;
    (* Then every 3600 s while running. *)
    let rec loop () =
      if not pm.running then Lwt.return_unit
      else begin
        let open Lwt.Syntax in
        let* () = Lwt_unix.sleep asmap_health_check_interval in
        if pm.running then run_asmap_health_check pm;
        loop ()
      end
    in
    Lwt.async loop
  end

(* Peer message handling loop for a single peer *)
let peer_message_loop (pm : t) (peer : Peer.peer) : unit Lwt.t =
  let open Lwt.Syntax in
  let rec loop () =
    if peer.state = Peer.Disconnected then
      (* The read side (Peer.read_message_with_timeout, lib/peer.ml:645-661)
         may flip peer.state to Disconnected on a read failure and return a
         clean [None] (= timeout).  The [None] maintenance arm below then
         re-enters [loop ()] and we land here.  Historically this guard
         exited SILENTLY without calling [remove_peer], leaving the peer as a
         zombie in [pm.peers]: the pinned re-dial in [maintain_connections]
         tests presence by (addr,port) with no state filter so it would never
         re-dial, and the stale/eviction reapers gate on [state = Ready] so
         none would reap it — permanently starving the connection.  Every
         OTHER exit path of this loop (ping-timeout, the exception handler,
         the protocol [`Disconnect]) calls [remove_peer]; this one must too.
         [remove_peer] is the only function that filters [pm.peers]; it is a
         no-op if the peer is already gone, so this cannot double-remove. *)
      remove_peer pm peer.id
    else if not pm.running then
      (* Manager is shutting down — [disconnect_all]/shutdown owns cleanup of
         [pm.peers], so do not remove here (preserves prior behaviour). *)
      Lwt.return_unit
    else begin
      Lwt.catch (fun () ->
        let* msg_opt = Peer.read_message_with_timeout peer 30.0 in
        match msg_opt with
        | None ->
          (* Timeout - perform periodic maintenance *)
          (* Check if we should send feefilter (BIP-133) *)
          let* () =
            if Peer.should_send_feefilter peer then
              let min_fee = match pm.mempool with
                | Some mp -> mp.Mempool.min_relay_fee
                | None -> 100L (* DEFAULT_MIN_RELAY_TX_FEE, policy.h:70 *)
              in
              let* _sent = Peer.maybe_send_feefilter peer min_fee in
              Lwt.return_unit
            else
              Lwt.return_unit
          in
          (* Check if peer needs ping *)
          if Peer.needs_ping peer then begin
            let* () = Peer.send_ping peer in
            loop ()
          end else if Peer.ping_timed_out peer then begin
            (* Peer not responding, disconnect *)
            let* () = remove_peer pm peer.id in
            Lwt.return_unit
          end else
            loop ()
        | Some msg ->
          (* Handle low-level protocol messages *)
          let* action = Peer.handle_message peer msg in
          (match action with
           | `Disconnect _reason ->
             remove_peer pm peer.id
           | `Continue ->
             (* Pass message to listeners *)
             let* () = Lwt_list.iter_s (fun listener ->
               Lwt.catch
                 (fun () -> listener msg peer)
                 (fun _exn -> Lwt.return_unit)
             ) pm.listeners in
             (* Handle addr/addrv2 messages and relay to 2 random peers *)
             let* () = (match msg with
              | P2p.AddrMsg addrs ->
                handle_addr pm peer addrs;
                relay_addr_to_random_peers pm peer;
                Lwt.return_unit
              | P2p.Addrv2Msg entries ->
                handle_addrv2 pm peer entries;
                relay_addr_to_random_peers pm peer;
                Lwt.return_unit
              | P2p.GetaddrMsg ->
                (* Anti-DoS getaddr response (Core net_processing.cpp:4816):
                   inbound-only + answer-once + 23%-capped. *)
                handle_getaddr pm peer
              | P2p.FeefilterMsg fee_rate ->
                peer.Peer.feefilter <- fee_rate;
                Lwt.return_unit
              | P2p.MempoolMsg ->
                (* BIP-35: peer is asking us to inv our mempool contents.
                   The actual send is wired via [Peer_manager.add_listener]
                   in [Cli.run] (it needs the [Sync.ibd_state] / mempool
                   handle, neither of which lives on [pm]).  This explicit
                   case keeps the dispatch self-documenting and ensures
                   that if the listener is ever removed, nothing in
                   [pm] silently drops the message. *)
                Lwt.return_unit
              (* BIP-37: Bloom filter messages.
                 All three gates on (Peer.our_services ()).bloom (BIP-111
                 §3: node MUST disconnect peers that send filter messages
                 when NODE_BLOOM is not advertised, unless the peer has
                 relay permission — camlcoin has no fine-grained permission
                 layer so we always disconnect).  Mirrors Bitcoin Core
                 net_processing.cpp:4964/4989/5017. *)
              | P2p.FilterLoadMsg f ->
                if not (Peer.our_services ()).bloom then begin
                  Log.warn (fun m ->
                    m "filterload from peer %d but NODE_BLOOM not advertised \
                       — disconnecting (BIP-111)" peer.Peer.id);
                  remove_peer pm peer.Peer.id
                end else if not (Bloom.is_within_size_constraints f) then begin
                  Log.warn (fun m ->
                    m "filterload from peer %d: oversized filter \
                       (vdata %d bytes, hash_funcs %d) — disconnecting"
                      peer.Peer.id
                      (Bytes.length f.Bloom.vdata)
                      f.Bloom.n_hash_funcs);
                  remove_peer pm peer.Peer.id
                end else begin
                  peer.Peer.bloom_filter <- Some f;
                  Log.debug (fun m ->
                    m "filterload from peer %d: stored filter \
                       (vdata %d bytes, hash_funcs %d, tweak %d, flags %d)"
                      peer.Peer.id
                      (Bytes.length f.Bloom.vdata)
                      f.Bloom.n_hash_funcs
                      f.Bloom.n_tweak
                      f.Bloom.n_flags);
                  Lwt.return_unit
                end
              | P2p.FilterAddMsg data ->
                if not (Peer.our_services ()).bloom then begin
                  Log.warn (fun m ->
                    m "filteradd from peer %d but NODE_BLOOM not advertised \
                       — disconnecting (BIP-111)" peer.Peer.id);
                  remove_peer pm peer.Peer.id
                end else begin
                  (match peer.Peer.bloom_filter with
                   | None ->
                     (* No filter loaded yet; insert acts like filterload with empty filter.
                        Core does not require filterload first; we mirror that behaviour. *)
                     let f = { Bloom.vdata = Bytes.create 0;
                               n_hash_funcs = 0; n_tweak = 0;
                               n_flags = Bloom.bloom_update_none } in
                     Bloom.insert f data;
                     peer.Peer.bloom_filter <- Some f
                   | Some f ->
                     Bloom.insert f data);
                  Lwt.return_unit
                end
              | P2p.FilterClearMsg ->
                if not (Peer.our_services ()).bloom then begin
                  Log.warn (fun m ->
                    m "filterclear from peer %d but NODE_BLOOM not advertised \
                       — disconnecting (BIP-111)" peer.Peer.id);
                  remove_peer pm peer.Peer.id
                end else begin
                  peer.Peer.bloom_filter <- None;
                  Log.debug (fun m ->
                    m "filterclear from peer %d: bloom filter cleared" peer.Peer.id);
                  Lwt.return_unit
                end
              | _ -> Lwt.return_unit)
             in
             loop ())
      ) (fun exn ->
        (* Connection error — log and disconnect the peer gracefully *)
        (match exn with
         | Peer.Peer_protocol_error msg ->
           Log.warn (fun m -> m "Protocol error from peer %d (%s): %s"
             peer.Peer.id peer.Peer.addr msg)
         | End_of_file ->
           Log.info (fun m -> m "Peer %d (%s) disconnected"
             peer.Peer.id peer.Peer.addr)
         | exn ->
           Log.warn (fun m -> m "Error from peer %d (%s): %s"
             peer.Peer.id peer.Peer.addr (Printexc.to_string exn)));
        remove_peer pm peer.id
      )
    end
  in
  loop ()

(* Start [peer_message_loop] for [peer] exactly once.  Idempotent via
   [peer.msg_loop_started]: inbound peers get their loop at accept time (so
   their pings are ponged from handshake onward, matching Core which services
   every peer regardless of IBD/header-sync state), and [enable_message_loops]
   later skips any peer already looping instead of spawning a second reader. *)
let ensure_msg_loop (pm : t) (peer : Peer.peer) : unit =
  if not peer.Peer.msg_loop_started then begin
    peer.Peer.msg_loop_started <- true;
    Lwt.async (fun () -> peer_message_loop pm peer)
  end

(* Check for stale chain tip and take corrective action *)
let check_stale_tip (pm : t) : unit Lwt.t =
  if pm.header_sync_active then Lwt.return_unit
  else
  let open Lwt.Syntax in
  let now = Unix.gettimeofday () in
  let time_since_update = now -. pm.last_tip_update in
  let ready_peers = get_ready_peers pm in
  let our_header_h =
    let h = Int32.to_int pm.header_height in
    if h > 0 then h else Int32.to_int pm.our_height
  in
  (* Find peers reporting higher block heights than our HEADER tip.
     VERSION start_height is not the network tip — cap liars. *)
  let higher_peers = List.filter (fun p ->
    p.Peer.best_height > Int32.of_int our_header_h
    && version_height_is_plausible ~our_header_height:our_header_h p.Peer.best_height
  ) ready_peers in
  (* Post-IBD bug fix: peer.best_height is only updated at VERSION handshake
     and on headers-received. INV block announcements do NOT update it, so
     post-IBD a fully-caught-up node sees all peers reporting their stale
     handshake-time height (≤ ours) and `higher_peers` stays empty
     indefinitely. Effect: no periodic getheaders ever fires; lag grows
     unbounded as the chain advances. Fix: when the higher_peers gate
     would otherwise suppress, fall back to polling any ready peer — the
     reply is cheap (empty if peer has no new headers, the canonical
     getheaders/headers handshake otherwise).

     2026-06-04 tip-follow fix: the poll is gated on [tip_poll_interval]
     (2 min), NOT the 30-min [stale_tip_check_interval], which is far too
     coarse to follow Bitcoin's ~10-min block cadence. The earlier 30-min
     gate is why camlcoin stalled at a post-IBD tip when its single
     [-connect] peer (Core over loopback) did NOT push a [headers]
     announcement: Core's SendMessages block-announce (net_processing.cpp
     ~5876-5888) needs an up-to-date [pindexBestKnownBlock] for us to send
     headers, but we never announce our own tip to Core (we only ever
     RECEIVE during IBD), so Core's view of our best block stays stale and
     it bails out of announcing. A proactive getheaders REQUEST is
     request-driven — Core answers from our locator's fork point regardless
     of [pindexBestKnownBlock] (net_processing.cpp:4306 / FindForkInGlobalIndex)
     — so a short self-poll reliably discovers new tip blocks. Peer
     eviction below stays on the 30-min interval (we don't want to churn
     peers every 2 min). Core's analogous STALE_CHECK_INTERVAL is 10 min;
     2 min is conservative and well within our 2s getheaders rate limit. *)
  let poll_peer =
    if higher_peers <> [] then
      (* Sort by best_height descending; ask the peer claiming the most. *)
      Some (List.hd (List.sort (fun a b ->
        Int32.compare b.Peer.best_height a.Peer.best_height
      ) higher_peers))
    else
      match ready_peers with
      | [] -> None
      | peers ->
        (* Pick any ready peer (prefer the most-recently-active = highest
           last_seen, biasing toward live, responsive connections). *)
        Some (List.hd (List.sort (fun a b ->
          compare b.Peer.last_seen a.Peer.last_seen
        ) peers))
  in
  if time_since_update > pm.tip_poll_interval && poll_peer <> None then begin
    let best_peer = match poll_peer with Some p -> p | None -> assert false in
    Log.info (fun m -> m "Stale tip check (no update for %.0fs), \
      polling peer %d (peer reports height %ld vs our block %ld header %ld)"
      time_since_update best_peer.Peer.id best_peer.Peer.best_height
      pm.our_height pm.header_height);
    (* Send getheaders anchored at pindexBestHeader, not the block tip. *)
    let getheaders = P2p.GetheadersMsg {
      version = 70016l;
      locator_hashes = getheaders_locator pm;
      hash_stop = Types.zero_hash;
    } in
    let* () = Lwt.catch
      (fun () -> Peer.send_message best_peer getheaders)
      (fun _exn -> Lwt.return_unit) in
    (* If tip is very stale (2x interval), AND we have a peer truly reporting
       higher (not the polling-fallback case), disconnect longest-behind peer.
       Skip the rotation if we only have the fallback peer — peers may all
       legitimately be at our tip. *)
    if should_rotate_stale_peer
         ~header_height:our_header_h
         ~block_height:(Int32.to_int pm.our_height)
         ~time_since_update
         ~stale_tip_check_interval:pm.stale_tip_check_interval
         ~has_plausibly_ahead_peer:(higher_peers <> []) then begin
      Log.info (fun m -> m "Tip severely stale (%.0fs), rotating longest-behind peer" time_since_update);
      (* Find peer that has been behind the longest *)
      let behind_peers = Hashtbl.fold (fun pid ts acc ->
        (pid, ts) :: acc
      ) pm.chain_sync_behind_since [] in
      let sorted_behind = List.sort (fun (_, ts1) (_, ts2) ->
        compare ts1 ts2  (* oldest timestamp first = behind longest *)
      ) behind_peers in
      match sorted_behind with
      | (pid, _) :: _ ->
        let* () = remove_peer pm pid in
        trigger_outbound_refill pm;
        Lwt.return_unit
      | [] ->
        (* No tracked behind peers; fall back to lowest height *)
        let sorted_asc = List.sort (fun a b ->
          Int32.compare a.Peer.best_height b.Peer.best_height
        ) ready_peers in
        (match sorted_asc with
        | [] -> Lwt.return_unit
        | lowest :: _ ->
          let* () = remove_peer pm lowest.Peer.id in
          trigger_outbound_refill pm;
          Lwt.return_unit)
    end else
      Lwt.return_unit
  end else
    Lwt.return_unit

(* Connection maintenance loop.
   Supervised with a top-level Lwt.catch so a transient exception
   (e.g. Unix_error EBADF from an fd-table pathology) cannot
   permanently kill the outbound dialer. Mirrors the pattern of
   accept_loop in start_listener. See
   wave2-2026-04-14/CAMLCOIN-SMALL-PATCH-FIX.md. *)
let maintain_connections (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  pm.trigger_refill <-
    (fun () ->
      trigger_outbound_refill pm;
      trigger_block_relay_refill pm);
  let rec loop () =
    if not pm.running then Lwt.return_unit
    else begin
      Lwt.catch (fun () ->
        let connect_mode = connect_only pm in
        (* Network-active gate (Core net.cpp:2351/3022/3219): while networking
           is disabled (`setnetworkactive false`) the outbound connect loop
           holds off establishing ANY new connection — the pinned --connect
           re-dial AND the addrman auto-outbound / block-relay refill AND the
           fixed-seed re-seed alike.  Existing peers stay up: the ping / dead-
           peer / behind-tip-eviction / stale-tip sweeps below run
           unconditionally.  Only NEW establishment is suppressed. *)
        (* Outbound slot maintenance.
           --connect mode (Core -connect / clearbit peer.zig:7050): do NOT
           auto-fill from addrman and do NOT open block-relay-only peers —
           the only outbound dials permitted are the pinned --connect peers.
           Re-dial any pinned peer that is not currently connected so a
           dropped/dead pinned peer keeps being retried (clearbit's
           maintainManualConnections). [add_peer] no-ops if already
           connected or if max_outbound is reached. *)
        let* () =
          if not pm.network_active then Lwt.return_unit
          else if connect_mode then begin
            Lwt_list.iter_s (fun (addr, port) ->
              if List.exists (fun p ->
                   p.Peer.addr = addr && p.Peer.port = port) pm.peers
              then Lwt.return_unit
              (* MANUAL connection (Core -connect): no netgroup-diversity or
                 outbound-slot gate, or a second pinned peer in the same /16
                 is never re-dialed either. *)
              else force_add_peer pm addr port
            ) pm.connect_peers
          end else begin
            (* Last-resort fixed-seed fallback (Core net.cpp add_fixed_seeds):
               fires the curated IPs when the address book is still empty after
               the 60s grace window (DNS / -addnode / -seednode had their
               chance).  One-shot, falls THROUGH after the normal DNS bootstrap
               — never replaces it.  No-op once fired / on a non-empty book. *)
            let _ : bool = maybe_add_fixed_seeds pm in
            (* Maintain full-relay and block-relay-only outbound connections
               via bounded parallel distinct-netgroup candidate dials. *)
            trigger_outbound_refill pm;
            trigger_block_relay_refill pm;
            Lwt.return_unit
          end
        in
        (* Ping idle peers *)
        (* Detached: a peer that stopped reading must not hold the
           maintenance loop (reconnects, dead-peer reaping) for its send
           timeout.  A failed ping send disconnects that peer. *)
        List.iter (fun peer ->
          if Peer.needs_ping peer then
            Lwt.async (fun () ->
              Lwt.catch (fun () -> Peer.send_ping peer)
                (fun _ -> Lwt.return_unit))
        ) pm.peers;
        (* Remove dead peers *)
        let now = Unix.gettimeofday () in
        let dead = List.filter (fun p ->
          p.Peer.state = Peer.Ready &&
          now -. p.last_seen > pm.config.dead_timeout
        ) pm.peers in
        let* () = Lwt_list.iter_s (fun p ->
          remove_peer pm p.Peer.id
        ) dead in
        (* Track how long each outbound peer has looked behind our tip.
           This is bookkeeping only (check_stale_tip uses it to pick the
           longest-behind peer to rotate).  It deliberately does NOT evict:
           best_height moves only on headers/VERSION, so a peer that
           announced the tip by cmpctblock/inv/block looks behind forever.
           Core has one chain-sync eviction (ConsiderEviction), which
           challenges with getheaders first; that is check_stale_peers /
           check_headers_timeout. *)
        let () =
          let our_h = Int32.to_int pm.our_height in
          let behind = List.filter (fun p ->
            p.Peer.state = Peer.Ready &&
            p.Peer.direction = Peer.Outbound &&
            Int32.to_int p.Peer.best_height < our_h - 1
          ) pm.peers in
          List.iter (fun p ->
            if not (Hashtbl.mem pm.chain_sync_behind_since p.Peer.id) then
              Hashtbl.replace pm.chain_sync_behind_since p.Peer.id now
          ) behind;
          let caught_up_ids = Hashtbl.fold (fun pid _ts acc ->
            match List.find_opt (fun p -> p.Peer.id = pid) behind with
            | Some _ -> acc
            | None -> pid :: acc
          ) pm.chain_sync_behind_since [] in
          List.iter (fun pid ->
            Hashtbl.remove pm.chain_sync_behind_since pid
          ) caught_up_ids
        in
        (* Check for stale chain tip *)
        let* () = check_stale_tip pm in
        (* Anti-eclipse feeler probe (Core net.cpp ThreadOpenConnections FEELER
           branch): every FEELER_INTERVAL=120s open ONE feeler to a NEW-table
           address to keep TRIED fresh.  Internally gated/bounded/off-budget and
           a no-op under --connect; fire-and-forget so a slow probe never stalls
           the connection-maintenance loop. *)
        Lwt.async (fun () -> maybe_open_feeler pm);
        (* Sleep before next iteration: use a short refill interval while below
           max_outbound with dialable candidates, interruptible immediately on
           outbound disconnect or stop. *)
        let sleep_s =
          if pm.network_active && not connect_mode
             && (active_outbound_count pm < pm.config.max_outbound
                 || block_relay_only_count pm < pm.config.max_block_relay_only)
             && (Hashtbl.length pm.outbound_dialing > 0
                 || Hashtbl.length pm.known_addrs > 0)
          then outbound_refill_interval
          else maintain_idle_interval
        in
        let* () = sleep_interruptible pm sleep_s in
        loop ()
      ) (fun exn ->
        Log.warn (fun m ->
          m "maintain_connections: transient exception: %s — retrying in 10s"
            (Printexc.to_string exn));
        let* () = sleep_interruptible pm maintain_idle_interval in
        loop ()
      )
    end
  in
  loop ()

(* Accept an inbound connection and perform reverse handshake *)
let accept_inbound (pm : t) (client_fd : Lwt_unix.file_descr)
    (client_addr : Unix.sockaddr) : unit Lwt.t =
  let open Lwt.Syntax in
  let addr_str, port = match client_addr with
    | Unix.ADDR_INET (ip, p) -> (Unix.string_of_inet_addr ip, p)
    | Unix.ADDR_UNIX s -> (s, 0) in
  (* Network-active gate (Core net.cpp:1786): while networking is disabled
     (`setnetworkactive false`) refuse NEW inbound connections.  Existing peers
     are untouched — only new establishment is suppressed.  Checked FIRST so we
     drop the socket before any eviction / handshake work. *)
  if not pm.network_active then begin
    Log.debug (fun m ->
      m "connection from %s:%d dropped: not accepting new connections"
        addr_str port);
    Lwt.catch
      (fun () -> Lwt_unix.close client_fd)
      (fun _ -> Lwt.return_unit)
  end else
  (* Too many sockets already in the handshake: refuse before anything
     else, and without evicting an established peer for an idle socket. *)
  if pm.inbound_pending >= max_pending_inbound then begin
    Log.debug (fun m ->
      m "connection from %s:%d dropped: %d inbound handshakes pending"
        addr_str port pm.inbound_pending);
    Lwt.catch
      (fun () -> Lwt_unix.close client_fd)
      (fun _ -> Lwt.return_unit)
  end else
  (* Banned address: refuse before the inbound-limit check, so a banned host
     reconnecting while our slots are full cannot make us evict a good peer
     and then be refused anyway.  Core CreateNodeFromAcceptedSocket checks
     IsBanned (net.cpp:1804-1810) before AttemptToEvictConnection
     (net.cpp:1820-1827). *)
  if is_banned pm addr_str then begin
    Log.debug (fun m ->
      m "connection from %s:%d dropped (banned)" addr_str port);
    Lwt.catch
      (fun () -> Lwt_unix.close client_fd)
      (fun _ -> Lwt.return_unit)
  end else
  (* Check inbound limits - try eviction before rejecting.  Sockets still
     handshaking count against max_inbound (Core AcceptConnection counts
     every inbound CNode, and a CNode exists from accept on); counting only
     finished handshakes let ~1,000 silent connections through. *)
  let* () =
    if inbound_slots_used pm >= pm.config.max_inbound then
      evict_inbound_peer pm
    else
      Lwt.return_unit
  in
  if inbound_slots_used pm >= pm.config.max_inbound then begin
    let* () = Lwt.catch
      (fun () -> Lwt_unix.close client_fd)
      (fun _ -> Lwt.return_unit) in
    Lwt.return_unit
  end
  (* Already connected? Compare (addr, port) — IP-only would block every
     inbound from a host where we already have one peer (e.g. localhost
     fleet runs multiple nodes on 127.0.0.1). For inbound the `port` is
     the client's source ephemeral port, so collisions only occur on
     literal duplicate TCP sockets, which is what we want to drop. *)
  else if List.exists (fun p -> p.Peer.addr = addr_str && p.Peer.port = port) pm.peers then begin
    let* () = Lwt.catch
      (fun () -> Lwt_unix.close client_fd)
      (fun _ -> Lwt.return_unit) in
    Lwt.return_unit
  end
  else begin
    let id = pm.next_peer_id in
    pm.next_peer_id <- pm.next_peer_id + 1;
    let now = Unix.gettimeofday () in
    Lwt.catch (fun () ->
      let peer = Peer.make_peer ~network:pm.network ~addr:addr_str ~port
        ~id ~direction:Peer.Inbound ~fd:client_fd () in
      (* Negotiated handshake: peeks 16 bytes to classify v1 vs v2 (BIP-324
         responder).  Falls through to perform_inbound_handshake when the
         peer sends a v1 VERSION header or when CAMLCOIN_BIP324_V2_INBOUND
         is OFF (the default). *)
      (* Hold a slot from here until the peer is in [peers] or the
         handshake fails; nothing yields between the checks above and this
         increment, so concurrent accepts cannot overshoot. *)
      pm.inbound_pending <- pm.inbound_pending + 1;
      let* () = Lwt.finalize
        (fun () ->
          let* () =
            Peer.perform_inbound_handshake_negotiated peer pm.our_height in
          pm.peers <- peer :: pm.peers;
          Lwt.return_unit)
        (fun () ->
          pm.inbound_pending <- pm.inbound_pending - 1;
          Lwt.return_unit) in
      (* Track connection time for eviction algorithm *)
      Hashtbl.replace pm.peer_connected_time peer.Peer.id now;
      (* Initialize stale peer tracking *)
      Hashtbl.replace pm.stale_state peer.Peer.id (create_stale_state ());
      (* Start inventory trickling for this peer *)
      Lwt.async (fun () -> Peer.start_trickling peer);
      (* Inbound peers get their message loop immediately — Core pongs and
         otherwise services every peer from handshake onward, independent of
         our own header-sync/IBD state.  Deferring inbound peers to
         [enable_message_loops] (post header sync) left an idle inbound peer
         with no reader, so its pings went unanswered until the remote's
         ping-timeout dropped us.  The header-sync source selector skips
         looped peers ([Peer.msg_loop_started]) so [sync_headers] never
         double-reads the socket this loop now drains. *)
      ensure_msg_loop pm peer;
      (* Self-address discovery + initial announcement (Core MaybeSendAddr). *)
      on_peer_handshake pm peer;
      Lwt.return_unit
    ) (fun exn ->
      (* Handshake failed — log the reason and clean up *)
      (match exn with
       | Peer.Peer_protocol_error msg ->
         Log.warn (fun m -> m "Handshake failed for %s:%d: %s" addr_str port msg)
       | Failure msg ->
         Log.info (fun m -> m "Handshake failed for %s:%d: %s" addr_str port msg)
       | exn ->
         Log.info (fun m -> m "Handshake failed for %s:%d: %s"
           addr_str port (Printexc.to_string exn)));
      Lwt.catch
        (fun () -> Lwt_unix.close client_fd)
        (fun _ -> Lwt.return_unit)
    )
  end

(* Start a TCP listener for inbound connections *)
let start_listener (pm : t) (port : int) : unit Lwt.t =
  let open Lwt.Syntax in
  let fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Lwt_unix.setsockopt fd Unix.SO_REUSEADDR true;
  let* () = Lwt_unix.bind fd (Unix.ADDR_INET (Unix.inet_addr_any, port)) in
  Lwt_unix.listen fd 128;
  pm.listener_fd <- Some fd;
  (* We accept connections on [port]: this is the port we advertise (Core
     GetListenPort), never the ephemeral source port a peer saw. *)
  pm.listen_port <- port;
  let rec accept_loop () =
    if not pm.running then Lwt.return_unit
    else begin
      Lwt.catch (fun () ->
        let* (client_fd, client_addr) = Lwt_unix.accept fd in
        (* Handle inbound connection asynchronously *)
        Lwt.async (fun () -> accept_inbound pm client_fd client_addr);
        accept_loop ()
      ) (fun exn ->
        if pm.running then begin
          (* Log and continue on transient errors *)
          let _ = exn in
          let* () = Lwt_unix.sleep 0.1 in
          accept_loop ()
        end else
          Lwt.return_unit
      )
    end
  in
  Lwt.async (fun () -> accept_loop ());
  Lwt.return_unit

(* Start the peer manager *)
let start (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  pm.running <- true;
  (* Anchor the fixed-seed grace window now: the 60s clock for the
     last-resort fallback starts from the moment the connection loop begins
     (Core net.cpp: start = GetTime() in ThreadOpenConnections). *)
  pm.start_ts <- Unix.gettimeofday ();
  let connect_mode = connect_only pm in
  (* Resolve DNS seeds — skipped when:
       (a) --connect pins the node to a fixed peer set (Core -connect
           implies -dnsseed=0), or
       (b) --nodnsseed / --dnsseed=0 was given (pm.config.dns_seed = false).
     Mirrors clearbit peer.zig:7039 (dnsSeeds() only on the non-connect
     branch) and bitcoin-core init.cpp DEFAULT_DNSSEED gating. *)
  let* () =
    if connect_mode then begin
      Log.info (fun m -> m
        "--connect: %d pinned peer(s); skipping DNS seeds + addrman bootstrap"
        (List.length pm.connect_peers));
      Lwt.return_unit
    end else if not pm.config.dns_seed then begin
      Log.info (fun m -> m "--nodnsseed: DNS seed resolution disabled");
      Lwt.return_unit
    end else begin
      let* seed_addrs = resolve_dns_seeds pm.network in
      Log.info (fun m -> m "Resolved %d addresses from DNS seeds" (List.length seed_addrs));
      List.iter (fun info ->
        Hashtbl.replace pm.known_addrs info.address info
      ) seed_addrs;
      Lwt.return_unit
    end
  in
  (* Add fallback peers — also skipped in --connect mode so the only
     outbound dials are the pinned peers (no addrman bootstrap). *)
  if not connect_mode then begin
    let fallback = get_fallback_peers pm.network in
    Log.info (fun m -> m "Added %d fallback peers" (List.length fallback));
    List.iter (add_known_addr pm) fallback
  end;
  (* Last-resort fixed-IP fallback (Core net.cpp add_fixed_seeds).  Fires here
     only for the immediate DNS-off / connect-disabled-but-empty case (the
     dns_disabled branch of the predicate); the 60s-grace empty-book case is
     handled by the maintain_connections loop below.  Falls THROUGH after the
     DNS + hostname-fallback bootstrap above — never replaces it. *)
  let _ : bool = maybe_add_fixed_seeds pm in
  (* Log asmap version at startup (mirrors Core: LogInfo "Using asmap version...").
     Reference: bitcoin-core/src/init.cpp LogInfo("Using asmap version %s...") *)
  (match pm.net_group_manager.Asmap.asmap with
   | None -> ()
   | Some data ->
     let ver = Asmap.asmap_version data in
     let hex = String.concat "" (List.init (String.length ver) (fun i ->
       Printf.sprintf "%02x" (Char.code ver.[i])))
     in
     Log.info (fun m -> m "Using asmap version %s for IP bucketing" hex));
  (* Start connection maintenance loop *)
  let maintenance = maintain_connections pm in
  (* Start the 45-second stale peer check timer *)
  start_stale_check_timer pm;
  (* Start the ASMap health-check timer (every 3600 s; no-op if no asmap). *)
  start_asmap_health_check_timer pm;
  (* Self-address re-announcement timer (Core MaybeSendAddr, 24h Poisson). *)
  start_local_addr_timer pm;
  (* Return immediately, maintenance runs in background *)
  Lwt.async (fun () -> maintenance);
  Lwt.return_unit

(* Enable message loops for all currently-connected outbound peers and
   for any future peers added via add_peer / add_block_relay_peer.
   MUST be called AFTER header sync finishes, because sync_headers reads
   directly from the peer socket and would race with peer_message_loop. *)
let enable_message_loops (pm : t) : unit =
  (* Start message loops for all currently connected peers (idempotent: an
     inbound peer already looping since accept is skipped, not double-read). *)
  List.iter (fun peer -> ensure_msg_loop pm peer) pm.peers;
  (* Install callback so future peers also get message loops *)
  pm.start_msg_loop <- (fun peer -> ensure_msg_loop pm peer)

(* Stop the peer manager *)
let stop (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  pm.running <- false;
  wake_maintain pm;
  (* Stop the stale peer check timer *)
  stop_stale_check_timer pm;
  (* Close the listener socket if open *)
  let* () = match pm.listener_fd with
    | Some fd ->
      pm.listener_fd <- None;
      Lwt.catch (fun () -> Lwt_unix.close fd) (fun _ -> Lwt.return_unit)
    | None -> Lwt.return_unit in
  Lwt_list.iter_s (fun p -> remove_peer pm p.Peer.id) pm.peers

(* Request getaddr from all peers *)
let request_addrs (pm : t) : unit Lwt.t =
  broadcast pm P2p.GetaddrMsg

(* Get statistics about known addresses *)
type addr_stats = {
  total_known : int;
  banned : int;
  tried : int;
  connected : int;
}

let get_addr_stats (pm : t) : addr_stats =
  let now = Unix.gettimeofday () in
  let total = Hashtbl.length pm.known_addrs in
  let banned_count = Hashtbl.fold (fun _ info acc ->
    if info.banned_until > now then acc + 1 else acc
  ) pm.known_addrs 0 in
  let tried_count = Hashtbl.fold (fun _ info acc ->
    if info.last_attempt > 0.0 then acc + 1 else acc
  ) pm.known_addrs 0 in
  let connected_count = List.length pm.peers in
  { total_known = total;
    banned = banned_count;
    tried = tried_count;
    connected = connected_count;
  }

(* Save currently active bans to the database.
   Each ban is stored under [Cf_chainstate.cf_ban_list] with key = address
   and value = 8-byte BE float (Int64.bits_of_float banned_until).
   Format unchanged from the legacy LogStorage backend; only the
   storage backend (RocksDB CF instead of data.log prefix) differs. *)
let save_bans (pm : t) (db : Storage.ChainDB.t) : unit =
  let now = Unix.gettimeofday () in
  (* First, remove stale ban entries from the DB *)
  Storage.ChainDB.iter_bans db (fun addr _value ->
    match Hashtbl.find_opt pm.known_addrs addr with
    | Some info when info.banned_until > now -> ()  (* still active, will overwrite *)
    | _ -> Storage.ChainDB.delete_ban db addr
  );
  (* Write all active bans *)
  Hashtbl.iter (fun addr info ->
    if info.banned_until > now then begin
      let cs = Cstruct.create 8 in
      Cstruct.BE.set_uint64 cs 0 (Int64.bits_of_float info.banned_until);
      Storage.ChainDB.put_ban db addr (Cstruct.to_string cs)
    end
  ) pm.known_addrs

(* Load persisted bans from the database.
   Returns the number of bans that are still active and were loaded. *)
let load_bans (pm : t) (db : Storage.ChainDB.t) : int =
  let now = Unix.gettimeofday () in
  let count = ref 0 in
  Storage.ChainDB.iter_bans db (fun addr value ->
    if String.length value >= 8 then begin
      let cs = Cstruct.of_string value in
      let banned_until = Int64.float_of_bits (Cstruct.BE.get_uint64 cs 0) in
      if banned_until > now then begin
        (match Hashtbl.find_opt pm.known_addrs addr with
         | Some info ->
           Hashtbl.replace pm.known_addrs addr
             { info with banned_until }
         | None ->
           Hashtbl.replace pm.known_addrs addr
             { address = addr;
               port = 0;
               services = 0L;
               last_connected = 0.0;
               last_attempt = 0.0;
               last_success = 0.0;
               failures = 0;
               banned_until;
               source = Addr;
               table_status = NotInTable });
        incr count
      end else
        (* Expired ban — clean up from DB *)
        Storage.ChainDB.delete_ban db addr
    end
  );
  !count

(* Save bans to JSON file (banlist.json) *)
let save_bans_json (pm : t) (filepath : string) : unit =
  let now = Unix.gettimeofday () in
  let bans = Hashtbl.fold (fun addr info acc ->
    if info.banned_until > now then
      `Assoc [
        ("address", `String addr);
        ("banned_until", `Float info.banned_until);
      ] :: acc
    else
      acc
  ) pm.known_addrs [] in
  let json = `List bans in
  let oc = open_out filepath in
  output_string oc (Yojson.Safe.pretty_to_string json);
  close_out oc

(* Load bans from JSON file (banlist.json) *)
let load_bans_json (pm : t) (filepath : string) : int =
  if not (Sys.file_exists filepath) then
    0
  else begin
    let now = Unix.gettimeofday () in
    let count = ref 0 in
    try
      let ic = open_in filepath in
      let content = really_input_string ic (in_channel_length ic) in
      close_in ic;
      let json = Yojson.Safe.from_string content in
      (match json with
       | `List entries ->
         List.iter (fun entry ->
           match entry with
           | `Assoc fields ->
             let addr = match List.assoc_opt "address" fields with
               | Some (`String a) -> Some a
               | _ -> None
             in
             let banned_until = match List.assoc_opt "banned_until" fields with
               | Some (`Float f) -> Some f
               | Some (`Int i) -> Some (float_of_int i)
               | _ -> None
             in
             (match addr, banned_until with
              | Some a, Some bu when bu > now ->
                (match Hashtbl.find_opt pm.known_addrs a with
                 | Some info ->
                   Hashtbl.replace pm.known_addrs a
                     { info with banned_until = bu }
                 | None ->
                   Hashtbl.replace pm.known_addrs a
                     { address = a;
                       port = 0;
                       services = 0L;
                       last_connected = 0.0;
                       last_attempt = 0.0;
                       last_success = 0.0;
                       failures = 0;
                       banned_until = bu;
                       source = Addr;
                       table_status = NotInTable });
                incr count
              | _ -> ())
           | _ -> ()
         ) entries
       | _ -> ());
      !count
    with _ -> 0
  end

(* Find peer by address *)
let find_peer_by_addr (pm : t) (addr : string) : Peer.peer option =
  List.find_opt (fun p -> p.Peer.addr = addr) pm.peers

(* Find peer by id *)
let find_peer_by_id (pm : t) (id : int) : Peer.peer option =
  List.find_opt (fun p -> p.Peer.id = id) pm.peers

(* addnode "add" — record a node string on the addnode-managed list, the
   camlcoin equivalent of [CConnman::AddNode] (bitcoin-core/src/net.cpp).
   Returns [false] — and makes NO change — when the node is already on the
   list, exactly as Core does (AddNode returns false on a string collision).
   The RPC layer turns that [false] into RPC_CLIENT_NODE_ALREADY_ADDED (-23)
   (src/rpc/net.cpp:362). Returns [true] when a fresh entry is recorded. *)
let add_added_node (pm : t) (node : string) : bool =
  if List.mem node pm.added_nodes then false
  else begin
    pm.added_nodes <- pm.added_nodes @ [node];
    true
  end

(* addnode "remove" — drop a node string from the addnode-managed list, the
   camlcoin equivalent of [CConnman::RemoveAddedNode] (src/net.cpp). Returns
   [false] when the node was never added (Core returns false after scanning
   the whole list), which the RPC layer turns into RPC_CLIENT_NODE_NOT_ADDED
   (-24) (src/rpc/net.cpp:368). Returns [true] when an entry was erased. *)
let remove_added_node (pm : t) (node : string) : bool =
  if List.mem node pm.added_nodes then begin
    pm.added_nodes <- List.filter (fun n -> n <> node) pm.added_nodes;
    true
  end else false

(* Snapshot of the current addnode-managed node strings (for getaddednodeinfo
   and tests). Mirrors reading [CConnman::m_added_node_params]. *)
let added_nodes (pm : t) : string list =
  pm.added_nodes

(* Snapshot of the live peer list (for getaddednodeinfo's added-list ->
   peer-table join). Mirrors iterating CConnman::m_nodes; per peer the caller
   reads [Peer.addr]/[Peer.port]/[Peer.direction]. *)
let get_peers (pm : t) : Peer.peer list =
  pm.peers

(* Get list of all peer statistics *)
let get_peer_stats (pm : t) : Peer.peer_stats list =
  List.map (fun peer ->
    let stats = Peer.get_stats peer in
    let mapped_as = Asmap.get_mapped_as pm.net_group_manager peer.Peer.addr in
    { stats with Peer.stat_mapped_as = mapped_as }
  ) pm.peers

(* Node-global cumulative P2P byte totals (recv, sent) across ALL connections
   including disconnected ones — the values getnettotals reports as
   totalbytesrecv / totalbytessent (Core CConnman::GetTotalBytesRecv/Sent,
   net.cpp:3300).  = bytes from already-departed peers (rolled up at
   [remove_peer]) PLUS the live peers' current per-peer counts. *)
let get_total_bytes (pm : t) : int * int =
  List.fold_left
    (fun (recv, sent) peer ->
       (recv + peer.Peer.bytes_received, sent + peer.Peer.bytes_sent))
    (pm.disconnected_bytes_recv, pm.disconnected_bytes_sent)
    pm.peers

(* Handle peer disconnect - re-queue in-flight blocks immediately *)
let on_peer_disconnect (pm : t) (peer_id : int)
    (requeue_blocks : Types.hash256 list -> unit) : unit Lwt.t =
  let open Lwt.Syntax in
  (* This should be called when a peer disconnects to immediately
     re-queue any blocks that were being downloaded from that peer *)
  match find_peer_by_id pm peer_id with
  | None -> Lwt.return_unit
  | Some _peer ->
    (* The caller should track which blocks were in-flight from this peer
       and call requeue_blocks with those hashes *)
    requeue_blocks [];
    let* () = remove_peer pm peer_id in
    Lwt.return_unit

(* ========== Anchor connections for eclipse attack protection ========== *)

(* Anchor connections are block-relay-only outbound connections that persist
   across restarts. They help prevent eclipse attacks by ensuring we maintain
   connections to peers we've successfully connected to before.
   See Bitcoin Core: MAX_BLOCK_RELAY_ONLY_ANCHORS = 2 *)

(* Save anchor connections to anchors.dat *)
let save_anchors (pm : t) (datadir : string) : unit =
  let filepath = Filename.concat datadir "anchors.dat" in
  (* Select up to max_block_relay_only_anchors outbound peers that are ready *)
  let outbound_ready = List.filter (fun p ->
    p.Peer.direction = Peer.Outbound && p.Peer.state = Peer.Ready
  ) pm.peers in
  let anchors = List.filteri (fun i _ ->
    i < pm.config.max_block_relay_only_anchors
  ) outbound_ready in
  let anchor_infos = List.map (fun p ->
    { anchor_addr = p.Peer.addr;
      anchor_port = p.Peer.port;
      anchor_services = Peer.services_to_int64 p.Peer.services }
  ) anchors in
  pm.anchors <- anchor_infos;
  (* Serialize to JSON *)
  let json = `List (List.map (fun a ->
    `Assoc [
      ("addr", `String a.anchor_addr);
      ("port", `Int a.anchor_port);
      ("services", `String (Int64.to_string a.anchor_services))
    ]
  ) anchor_infos) in
  try
    let oc = open_out filepath in
    output_string oc (Yojson.Safe.pretty_to_string json);
    close_out oc;
    Log.info (fun m -> m "Saved %d anchor connections to %s"
      (List.length anchor_infos) filepath)
  with exn ->
    Log.warn (fun m -> m "Failed to save anchors: %s" (Printexc.to_string exn))

(* Load anchor connections from anchors.dat *)
let load_anchors (pm : t) (datadir : string) : int =
  let filepath = Filename.concat datadir "anchors.dat" in
  if not (Sys.file_exists filepath) then
    0
  else begin
    try
      let ic = open_in filepath in
      let content = really_input_string ic (in_channel_length ic) in
      close_in ic;
      let json = Yojson.Safe.from_string content in
      let anchors = match json with
        | `List entries ->
          List.filter_map (fun entry ->
            match entry with
            | `Assoc fields ->
              let addr = match List.assoc_opt "addr" fields with
                | Some (`String a) -> Some a
                | _ -> None
              in
              let port = match List.assoc_opt "port" fields with
                | Some (`Int p) -> Some p
                | _ -> None
              in
              let services = match List.assoc_opt "services" fields with
                | Some (`String s) -> (try Some (Int64.of_string s) with _ -> Some 0L)
                | Some (`Int i) -> Some (Int64.of_int i)
                | _ -> Some 0L
              in
              (match addr, port, services with
               | Some a, Some p, Some s ->
                 Some { anchor_addr = a; anchor_port = p; anchor_services = s }
               | _ -> None)
            | _ -> None
          ) entries
        | _ -> []
      in
      pm.anchors <- anchors;
      Log.info (fun m -> m "Loaded %d anchor connections from %s"
        (List.length anchors) filepath);
      (* Delete the file after loading (anchors are one-time use) *)
      (try Unix.unlink filepath with _ -> ());
      List.length anchors
    with exn ->
      Log.warn (fun m -> m "Failed to load anchors: %s" (Printexc.to_string exn));
      0
  end

(* Get anchor connections to try on startup *)
let get_anchors (pm : t) : anchor_info list =
  pm.anchors

(* Clear anchors after connecting *)
let clear_anchors (pm : t) : unit =
  pm.anchors <- []

(* Connect to anchor peers (called on startup before DNS resolution) *)
let connect_to_anchors (pm : t) : unit Lwt.t =
  let open Lwt.Syntax in
  let anchors = pm.anchors in
  if anchors = [] then
    Lwt.return_unit
  else begin
    Log.info (fun m -> m "Connecting to %d anchor peers" (List.length anchors));
    let* () = Lwt_list.iter_s (fun anchor ->
      add_peer pm anchor.anchor_addr anchor.anchor_port
    ) anchors in
    clear_anchors pm;
    Lwt.return_unit
  end

(* ========== Address Manager Persistence (peers.dat-equivalent) ==========

   Axis #2 (persistent bucketed addrman).  Ports the lunarblock pilot
   (ac3eb03, src/peerman.lua _save_addrman/_load_addrman) to camlcoin.

   Reference: Bitcoin Core addrman.cpp Serialize/Unserialize (FILE_FORMAT,
   nKey, vvNew/vvTried) and CConnman::DumpAddresses / DumpPeerAddresses
   (every DUMP_PEERS_INTERVAL = 15min and on shutdown).  Core serialises the
   new + tried tables plus nKey so bucket layout survives restart; on load it
   restores placement (it does NOT re-shuffle into a flat list) unless the
   asmap changed, in which case it re-buckets from source.

   camlcoin twist (vs the lunarblock pilot): the bucket tables
   (new_table / tried_table : (int, string list) Hashtbl.t) store ONLY the
   addr-key strings (one bare IP per slot, position = list index).  The full
   peer_info lives in a SEPARATE known_addrs : (string, peer_info) Hashtbl.t.
   So we serialise BOTH the bucket key-lists AND known_addrs and RE-JOIN on
   load (the extra join the lunarblock single-table layout did not need).

   The file is an impl-native Yojson document (peers.dat is a LOCAL file, not
   wire/RPC, so byte-identical Core format is not required).  Each bucket is
   stored WITH its index and its ordered addr-key list, so bucket AND position
   (list order) are restored verbatim.  The salt (bucket_key) and asmap version
   are persisted so a future Core-style recompute-on-load remains possible
   without a format bump.  Atomic temp-file + rename, mirroring save_anchors.
   ====================================================================== *)

(* Serialised peers.dat version.  Bump only on an incompatible schema change. *)
let addrman_persist_version = 1

(* Hard ceiling on persisted addr-keys (matches the in-memory addrman capacity:
   new_bucket_count*bucket_size + tried_bucket_count*bucket_size).  The file
   cannot drive unbounded growth past this — load stops at the cap. *)
let addrman_persist_max_entries =
  new_bucket_count * bucket_size + tried_bucket_count * bucket_size

(* Path to the peers.dat-equivalent file in the datadir. *)
let addrman_file_path (datadir : string) : string =
  Filename.concat datadir "peers.dat"

(* Lowercase hex encode / decode for the raw 32-byte salt + asmap-version blob. *)
let to_hex (s : string) : string =
  let buf = Buffer.create (String.length s * 2) in
  String.iter (fun c -> Buffer.add_string buf (Printf.sprintf "%02x" (Char.code c))) s;
  Buffer.contents buf

let of_hex (h : string) : string option =
  let n = String.length h in
  if n = 0 || n land 1 <> 0 then None
  else
    try
      let buf = Buffer.create (n / 2) in
      let i = ref 0 in
      while !i < n do
        Buffer.add_char buf (Char.chr (int_of_string ("0x" ^ String.sub h !i 2)));
        i := !i + 2
      done;
      Some (Buffer.contents buf)
    with _ -> None

(* The asmap version currently in effect (hex SHA256 of the asmap bytes, or ""
   when no asmap is loaded), round-tripped like Core's serialized asmap checksum. *)
let current_asmap_version (pm : t) : string =
  match pm.net_group_manager.Asmap.asmap with
  | None -> ""
  | Some data -> to_hex (Asmap.asmap_version data)

(* Serialise one peer_info to JSON (the full record stored in known_addrs). *)
let peer_info_to_json (info : peer_info) : Yojson.Safe.t =
  let src_str = match info.source with
    | Dns -> "dns" | Addr -> "addr" | Manual -> "manual" | FixedSeed -> "fixedseed"
  in
  let status = match info.table_status with
    | InNew b -> `Assoc [("t", `String "new"); ("b", `Int b)]
    | InTried b -> `Assoc [("t", `String "tried"); ("b", `Int b)]
    | NotInTable -> `Assoc [("t", `String "none")]
  in
  `Assoc [
    ("address", `String info.address);
    ("port", `Int info.port);
    ("services", `String (Int64.to_string info.services));
    ("last_connected", `Float info.last_connected);
    ("last_attempt", `Float info.last_attempt);
    ("failures", `Int info.failures);
    ("banned_until", `Float info.banned_until);
    ("source", `String src_str);
    ("last_success", `Float info.last_success);
    ("table_status", status);
  ]

let peer_info_of_json (j : Yojson.Safe.t) : peer_info option =
  match j with
  | `Assoc f ->
    let s k = match List.assoc_opt k f with Some (`String v) -> Some v | _ -> None in
    let i k = match List.assoc_opt k f with
      | Some (`Int v) -> Some v | Some (`Intlit v) -> int_of_string_opt v | _ -> None in
    let fl k = match List.assoc_opt k f with
      | Some (`Float v) -> Some v | Some (`Int v) -> Some (float_of_int v) | _ -> None in
    (match s "address", i "port" with
     | Some address, Some port ->
       let services =
         match List.assoc_opt "services" f with
         | Some (`String v) -> (try Int64.of_string v with _ -> 0L)
         | Some (`Int v) -> Int64.of_int v
         | _ -> 0L
       in
       let source = match s "source" with
         | Some "dns" -> Dns | Some "manual" -> Manual
         | Some "fixedseed" -> FixedSeed | _ -> Addr
       in
       let table_status = match List.assoc_opt "table_status" f with
         | Some (`Assoc tf) ->
           (match (match List.assoc_opt "t" tf with Some (`String t) -> t | _ -> "none"),
                  (match List.assoc_opt "b" tf with
                   | Some (`Int b) -> b | _ -> -1) with
            | "new", b -> InNew b
            | "tried", b -> InTried b
            | _ -> NotInTable)
         | _ -> NotInTable
       in
       Some {
         address; port; services;
         last_connected = Option.value (fl "last_connected") ~default:0.0;
         last_attempt = Option.value (fl "last_attempt") ~default:0.0;
         failures = Option.value (i "failures") ~default:0;
         banned_until = Option.value (fl "banned_until") ~default:0.0;
         source;
         last_success = Option.value (fl "last_success") ~default:0.0;
         table_status;
       }
     | _ -> None)
  | _ -> None

(* Build a serialisable snapshot of the bucketed addrman + known_addrs.
   Bucket key-lists are emitted in list order so position survives verbatim. *)
let serialize_addrman (pm : t) : Yojson.Safe.t =
  let table_to_json (tbl : (int, string list) Hashtbl.t) : Yojson.Safe.t =
    let buckets = Hashtbl.fold (fun bucket addrs acc ->
      `Assoc [
        ("b", `Int bucket);
        ("a", `List (List.map (fun a -> `String a) addrs));
      ] :: acc
    ) tbl [] in
    `List buckets
  in
  let known = Hashtbl.fold (fun _addr info acc ->
    peer_info_to_json info :: acc
  ) pm.known_addrs [] in
  `Assoc [
    ("version", `Int addrman_persist_version);
    ("nkey", `String (to_hex pm.bucket_key));
    ("asmap_version", `String (current_asmap_version pm));
    ("new", table_to_json pm.new_table);
    ("tried", table_to_json pm.tried_table);
    ("known", `List known);
  ]

(* Restore the bucketed addrman + known_addrs from a parsed snapshot.
   Resets the in-memory tables, restores bucket_key (so subsequent inserts
   bucket consistently with the persisted layout), re-populates the bucket
   key-lists VERBATIM (bucket index + list order = position), and RE-JOINS the
   known_addrs records.  Any addr-key that lacks a known record is rebuilt with
   a minimal peer_info so the join never drops a bucket slot.  Bounded at
   addrman_persist_max_entries.  Raises on a structurally broken snapshot; the
   caller guards with try/with and falls back to an empty addrman. *)
let deserialize_addrman (pm : t) (snap : Yojson.Safe.t) : unit =
  let fields = match snap with `Assoc f -> f | _ -> failwith "not an object" in
  let get k = List.assoc_opt k fields in
  (* version gate *)
  (match get "version" with
   | Some (`Int v) when v = addrman_persist_version -> ()
   | _ -> failwith "bad/missing version");
  (* shape gate *)
  let new_j = match get "new" with Some (`List l) -> l | _ -> failwith "missing new" in
  let tried_j = match get "tried" with Some (`List l) -> l | _ -> failwith "missing tried" in
  let known_j = match get "known" with Some (`List l) -> l | _ -> [] in

  (* Restore the salt FIRST so any later re-bucketing matches the file. *)
  (match get "nkey" with
   | Some (`String h) -> (match of_hex h with Some k when String.length k = 32 -> pm.bucket_key <- k | _ -> ())
   | _ -> ());

  (* Start from a clean, empty addrman. *)
  Hashtbl.reset pm.new_table;
  Hashtbl.reset pm.tried_table;
  Hashtbl.reset pm.known_addrs;

  let loaded = ref 0 in
  let cap = addrman_persist_max_entries in

  (* Re-join: index the persisted full records by address. *)
  let known_idx : (string, peer_info) Hashtbl.t = Hashtbl.create 1024 in
  List.iter (fun j ->
    match peer_info_of_json j with
    | Some info -> Hashtbl.replace known_idx info.address info
    | None -> ()
  ) known_j;

  (* Restore one bucket table verbatim, capped, populating known_addrs via the
     re-join (synthesising a minimal record for any orphaned addr-key). *)
  let restore_table (entries : Yojson.Safe.t list)
      (tbl : (int, string list) Hashtbl.t) (nbuckets : int)
      (mk_status : int -> addr_table_status) : unit =
    List.iter (fun je ->
      match je with
      | `Assoc bf ->
        let bucket = match List.assoc_opt "b" bf with Some (`Int b) -> b | _ -> -1 in
        let addrs = match List.assoc_opt "a" bf with
          | Some (`List l) -> List.filter_map (function `String s -> Some s | _ -> None) l
          | _ -> []
        in
        if bucket >= 0 && bucket < nbuckets then begin
          (* Preserve list order (= position); cap per-bucket and overall. *)
          let kept = ref [] in
          List.iter (fun a ->
            if !loaded < cap && List.length !kept < bucket_size then begin
              kept := a :: !kept;
              incr loaded;
              (* Re-join the full record (or synthesise a minimal one). *)
              if not (Hashtbl.mem pm.known_addrs a) then begin
                let info =
                  match Hashtbl.find_opt known_idx a with
                  | Some info -> { info with table_status = mk_status bucket }
                  | None ->
                    { address = a; port = 0; services = 0L;
                      last_connected = 0.0; last_attempt = 0.0; failures = 0;
                      banned_until = 0.0; source = Addr; last_success = 0.0;
                      table_status = mk_status bucket }
                in
                Hashtbl.replace pm.known_addrs a info
              end
            end
          ) addrs;
          let ordered = List.rev !kept in
          if ordered <> [] then Hashtbl.replace tbl bucket ordered
        end
      | _ -> ()
    ) entries
  in

  (* Tried first (Core: tried placement is authoritative). *)
  restore_table tried_j pm.tried_table tried_bucket_count (fun b -> InTried b);
  restore_table new_j pm.new_table new_bucket_count (fun b -> InNew b);

  (* Re-join any remaining known records whose addr was NOT in a bucket (e.g.
     ban-only entries, parked hostnames) so known_addrs is fully restored. *)
  Hashtbl.iter (fun addr info ->
    if not (Hashtbl.mem pm.known_addrs addr) then
      Hashtbl.replace pm.known_addrs addr info
  ) known_idx;

  let asmap_v = match get "asmap_version" with Some (`String s) -> s | _ -> "" in
  let cur = current_asmap_version pm in
  if asmap_v <> "" && cur <> "" && asmap_v <> cur then
    Log.info (fun m -> m "addrman: asmap changed since last save (placement kept; \
                          Core would re-bucket new entries from source)")

(* Persist the bucketed addrman to peers.dat (atomic temp-file + rename).
   Mirrors save_anchors / save_bans_json.  Never raises — a failed write leaves
   the in-memory addrman untouched and is logged, not fatal. *)
let save_addrman (pm : t) (datadir : string) : unit =
  let filepath = addrman_file_path datadir in
  let tmp = filepath ^ ".tmp" in
  try
    let json = serialize_addrman pm in
    let oc = open_out tmp in
    output_string oc (Yojson.Safe.to_string json);
    close_out oc;
    Sys.rename tmp filepath;
    Log.info (fun m -> m "Saved addrman (%d new + %d tried) to %s"
      (new_table_size pm) (tried_table_size pm) filepath)
  with exn ->
    (try Sys.remove tmp with _ -> ());
    Log.warn (fun m -> m "Failed to save addrman: %s" (Printexc.to_string exn))

(* Load the bucketed addrman from peers.dat, replacing the empty cold start.
   Graceful on every failure mode (missing / unreadable / corrupt JSON / wrong
   version / wrong shape / oversized): falls back to the already-initialised
   empty addrman and returns false, so the caller proceeds to DNS/fixed seeds.
   NEVER raises — a truncated file from an unclean shutdown must not hard-down
   boot.  Returns true if a valid snapshot was loaded. *)
let load_addrman (pm : t) (datadir : string) : bool =
  let filepath = addrman_file_path datadir in
  if not (Sys.file_exists filepath) then
    false  (* missing file → cold start (normal first boot) *)
  else
    try
      let ic = open_in filepath in
      let len = in_channel_length ic in
      (* Guard against a pathologically large file before reading it in. *)
      let max_bytes = 64 * 1024 * 1024 in
      if len > max_bytes then begin
        close_in ic;
        Log.warn (fun m -> m "addrman: peers.dat too large (%d bytes) — cold start" len);
        false
      end else begin
        let content = really_input_string ic len in
        close_in ic;
        let snap = Yojson.Safe.from_string content in
        (* Reset to a clean empty addrman before applying, so a mid-way failure
           leaves a coherent (empty) state, never a half-loaded one. *)
        Hashtbl.reset pm.new_table;
        Hashtbl.reset pm.tried_table;
        Hashtbl.reset pm.known_addrs;
        deserialize_addrman pm snap;
        Log.info (fun m -> m "Loaded addrman from %s: %d new + %d tried"
          filepath (new_table_size pm) (tried_table_size pm));
        true
      end
    with exn ->
      Log.warn (fun m -> m "addrman: peers.dat corrupt/unreadable (%s) — cold start"
        (Printexc.to_string exn));
      (* Ensure a clean empty addrman after a partial/failed load. *)
      Hashtbl.reset pm.new_table;
      Hashtbl.reset pm.tried_table;
      Hashtbl.reset pm.known_addrs;
      false

(* Interval between periodic addrman dumps (Core CConnman DUMP_PEERS_INTERVAL
   = 15min) so a crash/SIGKILL (no clean shutdown) still leaves a recent
   peers.dat to restore on the next boot. *)
let addrman_dump_interval = 900.0

(* Start the periodic addrman dump timer.  Mirrors start_asmap_health_check_timer
   / Core CConnman::Start scheduling DumpAddresses.  Runs every
   addrman_dump_interval while the manager is running.  Started from cli.ml
   (which owns the datadir), beside the anchors/bans persistence. *)
let start_addrman_dump_timer (pm : t) (datadir : string) : unit =
  let rec loop () =
    if not pm.running then Lwt.return_unit
    else begin
      let open Lwt.Syntax in
      let* () = Lwt_unix.sleep addrman_dump_interval in
      if pm.running then save_addrman pm datadir;
      loop ()
    end
  in
  Lwt.async loop

(* ========== Eclipse protection statistics ========== *)

(* Statistics about address bucket tables *)
type bucket_stats = {
  new_table_entries : int;
  new_table_buckets_used : int;
  tried_table_entries : int;
  tried_table_buckets_used : int;
  outbound_netgroups : int;
  anchor_count : int;
}

let get_bucket_stats (pm : t) : bucket_stats =
  { new_table_entries = new_table_size pm;
    new_table_buckets_used = Hashtbl.length pm.new_table;
    tried_table_entries = tried_table_size pm;
    tried_table_buckets_used = Hashtbl.length pm.tried_table;
    outbound_netgroups = Hashtbl.length pm.outbound_netgroups;
    anchor_count = List.length pm.anchors;
  }

(* Periodic address gossip: relay known addresses to connected peers.
   Selects up to 1000 addresses from the tried table and sends them
   to each peer that has completed the handshake. Called periodically. *)
let gossip_addresses (pm : t) : unit Lwt.t =
  let now = Int32.of_float (Unix.gettimeofday ()) in
  let addrs = Hashtbl.fold (fun _k info acc ->
    if List.length acc >= 1000 then acc
    else begin
      let addr_bytes = Cstruct.create 16 in
      (* Encode IPv4 as IPv4-mapped IPv6 *)
      let parts = String.split_on_char '.' info.address in
      if List.length parts = 4 then begin
        for i = 0 to 9 do Cstruct.set_uint8 addr_bytes i 0 done;
        Cstruct.set_uint8 addr_bytes 10 0xFF;
        Cstruct.set_uint8 addr_bytes 11 0xFF;
        List.iteri (fun i s ->
          try Cstruct.set_uint8 addr_bytes (12 + i) (int_of_string s)
          with _ -> ()
        ) parts;
        let net_addr : Types.net_addr = {
          services = 1L;
          addr = addr_bytes;
          port = info.port;
        } in
        (now, net_addr) :: acc
      end else acc
    end
  ) pm.known_addrs [] in
  if addrs = [] then Lwt.return_unit
  else begin
    let msg = P2p.AddrMsg addrs in
    send_detached pm.peers (fun peer ->
      if peer.Peer.state = Peer.Ready then Some msg else None);
    Lwt.return_unit
  end

(* ============================================================================
   BIP 152: High-Bandwidth Compact Block Relay

   Bitcoin Core maintains up to 3 peers for high-bandwidth compact block relay.
   When a new block is found, we send cmpctblock immediately to these peers
   without waiting for inv/getdata. This reduces block propagation latency.

   Reference: Bitcoin Core net_processing.cpp MaybeSetPeerAsAnnouncingHeaderAndIDs()
   ============================================================================ *)

(* Maximum number of high-bandwidth compact block peers *)
let max_hb_compact_peers = 3

(* Check if a peer supports compact block relay version 2 (segwit-aware) *)
let supports_compact_blocks (peer : Peer.peer) : bool =
  peer.Peer.cmpct_version >= 2L && peer.Peer.services.Peer.witness

(* Send sendcmpct message to designate a peer for high-bandwidth mode.
   Returns true if the message was sent successfully. *)
let send_sendcmpct (_pm : t) (peer : Peer.peer) ~(high_bandwidth : bool) : bool Lwt.t =
  let open Lwt.Syntax in
  if peer.Peer.state <> Peer.Ready then
    Lwt.return false
  else
    Lwt.catch (fun () ->
      let msg = P2p.make_sendcmpct_msg ~high_bandwidth in
      let* () = Peer.send_message peer msg in
      Lwt.return true
    ) (fun _exn -> Lwt.return false)

(* Designate a peer for high-bandwidth compact block relay.
   Maintains at most max_hb_compact_peers peers in HB mode.
   Prioritizes outbound peers (at least 1 outbound if possible).
   Reference: Bitcoin Core MaybeSetPeerAsAnnouncingHeaderAndIDs() *)
let maybe_set_hb_compact_peer (pm : t) (peer : Peer.peer) : unit Lwt.t =
  let open Lwt.Syntax in
  (* Don't enable for block-relay-only peers or peers without cmpctblock support *)
  if peer.Peer.block_relay_only then Lwt.return_unit
  else if not (supports_compact_blocks peer) then Lwt.return_unit
  else begin
    let peer_id = peer.Peer.id in
    (* Already in HB list? Move to end (most recently active) *)
    if List.mem peer_id pm.hb_compact_peers then begin
      pm.hb_compact_peers <- List.filter ((<>) peer_id) pm.hb_compact_peers @ [peer_id];
      Lwt.return_unit
    end else begin
      (* Count outbound HB peers *)
      let count_outbound () =
        List.fold_left (fun acc pid ->
          match List.find_opt (fun p -> p.Peer.id = pid) pm.peers with
          | Some p when p.Peer.direction = Peer.Outbound -> acc + 1
          | _ -> acc
        ) 0 pm.hb_compact_peers
      in
      (* Check if we need to evict a peer to maintain outbound preference *)
      let n_hb = List.length pm.hb_compact_peers in
      if n_hb >= max_hb_compact_peers then begin
        let num_outbound_hb = count_outbound () in
        (* If we're adding inbound and have exactly 1 outbound, don't evict outbound *)
        let should_protect_outbound =
          peer.Peer.direction = Peer.Inbound && num_outbound_hb = 1
        in
        (* Find peer to evict: front of list, but skip outbound if protecting *)
        let rec find_evict_id = function
          | [] -> None
          | pid :: rest ->
            match List.find_opt (fun p -> p.Peer.id = pid) pm.peers with
            | Some p when should_protect_outbound && p.Peer.direction = Peer.Outbound ->
              find_evict_id rest
            | Some _ -> Some pid
            | None -> find_evict_id rest
        in
        match find_evict_id pm.hb_compact_peers with
        | None -> Lwt.return_unit  (* No peer to evict *)
        | Some evict_id ->
          (* Downgrade the evicted peer to low-bandwidth *)
          let* () = match List.find_opt (fun p -> p.Peer.id = evict_id) pm.peers with
            | Some evict_peer ->
              let* _sent = send_sendcmpct pm evict_peer ~high_bandwidth:false in
              Lwt.return_unit
            | None -> Lwt.return_unit
          in
          pm.hb_compact_peers <- List.filter ((<>) evict_id) pm.hb_compact_peers;
          (* Upgrade the new peer *)
          let* sent = send_sendcmpct pm peer ~high_bandwidth:true in
          if sent then
            pm.hb_compact_peers <- pm.hb_compact_peers @ [peer_id];
          Lwt.return_unit
      end else begin
        (* Room for more HB peers - just add *)
        let* sent = send_sendcmpct pm peer ~high_bandwidth:true in
        if sent then
          pm.hb_compact_peers <- pm.hb_compact_peers @ [peer_id];
        Lwt.return_unit
      end
    end
  end

(* Remove a peer from the high-bandwidth compact block list (on disconnect) *)
let remove_hb_compact_peer (pm : t) (peer_id : int) : unit =
  pm.hb_compact_peers <- List.filter ((<>) peer_id) pm.hb_compact_peers

(* Get all peers designated for high-bandwidth compact block relay *)
let get_hb_compact_peers (pm : t) : Peer.peer list =
  List.filter_map (fun pid ->
    List.find_opt (fun p -> p.Peer.id = pid && p.Peer.state = Peer.Ready) pm.peers
  ) pm.hb_compact_peers

(* Relay a compact block to all high-bandwidth peers.
   Called when a new block is validated and connected.
   Skips peers that don't have the previous block header yet. *)
let relay_compact_block (pm : t) (block : Types.block)
    ~(peer_has_header : Peer.peer -> Types.hash256 -> bool) : unit Lwt.t =
  let prev_hash = block.header.prev_block in
  let cb = P2p.create_compact_block block in
  let msg = P2p.CmpctblockMsg cb in
  let hb_peers = get_hb_compact_peers pm in
  send_detached hb_peers (fun peer ->
    if peer_has_header peer prev_hash then Some msg else None);
  Lwt.return_unit

(* Create a transaction lookup table from mempool for compact block reconstruction *)
let create_mempool_lookup (pm : t) ~(k0 : int64) ~(k1 : int64)
    : (int64, Types.transaction) Hashtbl.t =
  match pm.mempool with
  | None -> Hashtbl.create 0
  | Some mp -> Mempool.create_short_id_lookup mp ~k0 ~k1

(* Attempt to reconstruct a block from a compact block using mempool transactions.
   Returns the reconstructed block if successful, or a list of missing indices. *)
let reconstruct_from_mempool (pm : t) (cb : P2p.compact_block)
    : P2p.reconstruct_status =
  let (k0, k1) = Crypto.SipHash.derive_keys cb.header cb.nonce in
  let lookup_tbl = create_mempool_lookup pm ~k0 ~k1 in
  let lookup = { P2p.by_short_id = lookup_tbl } in
  P2p.reconstruct_block cb lookup
