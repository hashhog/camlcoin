(* Outbound full-relay peer maintenance across peer churn (DONE 3b).

   Verifies that:
   1. Dropping a full-relay outbound peer immediately triggers replacement
      instead of waiting for the 10s maintain_connections sleep.
   2. Refill skips already-connected outbound netgroups and dials multiple
      candidates in parallel so a dead/unreachable candidate does not stall
      recovery below max_outbound.
   3. Concurrent replacement dials strictly enforce max_outbound and netgroup
      diversity (never overshooting above max_outbound).
   4. Repeated peer churn recovers promptly to max_outbound with all peers
      reported as "outbound-full-relay".

   Command: dune build @test/outbound_peer_refill/runtest --force *)

open Camlcoin

let start_test_server () =
  let open Lwt.Syntax in
  let server_pm =
    Peer_manager.create
      ~config:{ Peer_manager.default_config with
                max_outbound = 0;
                max_block_relay_only = 0;
                max_inbound = 128;
                dns_seed = false }
      Consensus.regtest
  in
  server_pm.Peer_manager.running <- true;
  let* () = Peer_manager.start_listener server_pm 0 in
  let port =
    match server_pm.Peer_manager.listener_fd with
    | Some fd ->
      (match Unix.getsockname (Lwt_unix.unix_file_descr fd) with
       | Unix.ADDR_INET (_, p) -> p
       | Unix.ADDR_UNIX _ -> failwith "expected ADDR_INET")
    | None -> failwith "listener_fd missing"
  in
  Lwt.return (server_pm, port)

let closed_ephemeral_port () =
  let fd = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt fd Unix.SO_REUSEADDR true;
  Unix.bind fd (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  let port =
    match Unix.getsockname fd with
    | Unix.ADDR_INET (_, p) -> p
    | Unix.ADDR_UNIX _ -> failwith "expected ADDR_INET"
  in
  Unix.close fd;
  port

let make_client_pm ?(max_outbound = 8) ?(max_block_relay_only = 0)
    ?(retry_delay = Peer_manager.default_config.retry_delay) () =
  let cfg =
    { Peer_manager.default_config with
      max_outbound;
      max_block_relay_only;
      retry_delay;
      dns_seed = false }
  in
  Peer_manager.create ~config:cfg Consensus.regtest

let add_candidate ?(last_attempt = 0.0) pm ~addr ~port =
  Hashtbl.replace pm.Peer_manager.known_addrs addr
    { Peer_manager.address = addr;
      port;
      services = 9L;
      last_connected = 0.0;
      last_attempt;
      last_success = 0.0;
      failures = 0;
      banned_until = 0.0;
      source = Peer_manager.Addr;
      table_status = Peer_manager.InTried 0 }

let wait_until ~timeout_s pred =
  let open Lwt.Syntax in
  let deadline = Unix.gettimeofday () +. timeout_s in
  let rec loop () =
    if pred () then Lwt.return_true
    else if Unix.gettimeofday () >= deadline then Lwt.return_false
    else
      let* () = Lwt_unix.sleep 0.05 in
      loop ()
  in
  loop ()

let connect_initial pm ~server_port ~n =
  let open Lwt.Syntax in
  let rec loop i =
    if i > n then Lwt.return_unit
    else
      let addr = Printf.sprintf "127.%d.0.1" i in
      let* () = Peer_manager.add_peer pm addr server_port in
      loop (i + 1)
  in
  loop 1

let with_client_and_server ?(max_outbound = 8) ?(max_block_relay_only = 0)
    ?(retry_delay = Peer_manager.default_config.retry_delay) f =
  (* Use v1 handshake in unit tests for fast, deterministic loopback setup. *)
  Unix.putenv "CAMLCOIN_BIP324_V2_OUTBOUND" "0";
  Lwt_main.run
    (let open Lwt.Syntax in
     let* (server_pm, server_port) = start_test_server () in
     let client_pm =
       make_client_pm ~max_outbound ~max_block_relay_only ~retry_delay ()
     in
     Lwt.finalize
       (fun () -> f client_pm server_pm server_port)
       (fun () ->
         let* () = Peer_manager.stop client_pm in
         Peer_manager.stop server_pm))

let start_delayed_test_server ~(delay_for_accept : int -> float) () =
  let open Lwt.Syntax in
  let server_pm =
    Peer_manager.create
      ~config:{ Peer_manager.default_config with
                max_outbound = 0;
                max_block_relay_only = 0;
                max_inbound = 128;
                dns_seed = false }
      Consensus.regtest
  in
  server_pm.Peer_manager.running <- true;
  let fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Lwt_unix.setsockopt fd Unix.SO_REUSEADDR true;
  let* () = Lwt_unix.bind fd (Unix.ADDR_INET (Unix.inet_addr_any, 0)) in
  Lwt_unix.listen fd 128;
  server_pm.Peer_manager.listener_fd <- Some fd;
  let port =
    match Unix.getsockname (Lwt_unix.unix_file_descr fd) with
    | Unix.ADDR_INET (_, p) -> p
    | Unix.ADDR_UNIX _ -> failwith "expected ADDR_INET"
  in
  let accept_idx = ref 0 in
  let rec accept_loop () =
    if not server_pm.Peer_manager.running then Lwt.return_unit
    else
      Lwt.catch
        (fun () ->
          let* (client_fd, client_addr) = Lwt_unix.accept fd in
          incr accept_idx;
          let n = !accept_idx in
          let d = delay_for_accept n in
          Lwt.async (fun () ->
            let* () = if d > 0.0 then Lwt_unix.sleep d else Lwt.return_unit in
            if server_pm.Peer_manager.running then
              Peer_manager.accept_inbound server_pm client_fd client_addr
            else
              Lwt.catch (fun () -> Lwt_unix.close client_fd) (fun _ -> Lwt.return_unit));
          accept_loop ())
        (fun _ -> Lwt.return_unit)
  in
  Lwt.async accept_loop;
  Lwt.return (server_pm, port)

(* 1. Dropping one full-relay outbound peer must trigger immediate replacement
      without waiting for the 10s periodic maintain_connections sleep. *)
let test_immediate_refill_on_disconnect () =
  with_client_and_server (fun pm _server_pm server_port ->
    let open Lwt.Syntax in
    let* () = connect_initial pm ~server_port ~n:8 in
    Alcotest.(check int) "initial outbound count" 8
      (Peer_manager.outbound_peer_count pm);
    for i = 9 to 12 do
      add_candidate pm ~addr:(Printf.sprintf "127.%d.0.1" i) ~port:server_port
    done;
    pm.Peer_manager.running <- true;
    Lwt.async (fun () -> Peer_manager.maintain_connections pm);
    (* Let maintain_connections finish its initial pass (needed = 0) and enter
       its idle sleep before we drop a peer. *)
    let* () = Lwt_unix.sleep 0.25 in
    let victim = List.hd pm.Peer_manager.peers in
    let* () = Peer_manager.remove_peer pm victim.Peer.id in
    let* recovered =
      wait_until ~timeout_s:2.5 (fun () ->
        Peer_manager.outbound_peer_count pm >= 8)
    in
    Alcotest.(check bool)
      "full-relay outbound refilled to 8 within 2.5s of disconnect"
      true recovered;
    Alcotest.(check int) "outbound count does not exceed max_outbound" 8
      (Peer_manager.outbound_peer_count pm);
    List.iter (fun p ->
      Alcotest.(check string) "connection_type is outbound-full-relay"
        "outbound-full-relay" (Peer_manager.connection_type_of_peer p)
    ) pm.Peer_manager.peers;
    Lwt.return_unit)

(* 2. Refill must skip already-connected outbound netgroups and dial in
      parallel so unreachable candidates do not stall recovery at 7. *)
let test_refill_skips_netgroup_collisions_and_dead_candidates () =
  with_client_and_server (fun pm _server_pm server_port ->
    let open Lwt.Syntax in
    let dead_port = closed_ephemeral_port () in
    let* () = connect_initial pm ~server_port ~n:8 in
    Alcotest.(check int) "initial outbound count" 8
      (Peer_manager.outbound_peer_count pm);
    (* Add 4 candidates sharing /16 netgroups with connected peers 1..4 *)
    for i = 1 to 4 do
      add_candidate pm ~addr:(Printf.sprintf "127.%d.0.2" i) ~port:server_port
    done;
    (* Add 2 dead candidates on distinct netgroups *)
    add_candidate pm ~addr:"127.15.0.1" ~port:dead_port;
    add_candidate pm ~addr:"127.16.0.1" ~port:dead_port;
    (* Add 1 live candidate on a distinct netgroup *)
    add_candidate pm ~addr:"127.17.0.1" ~port:server_port;
    pm.Peer_manager.running <- true;
    Lwt.async (fun () -> Peer_manager.maintain_connections pm);
    let* () = Lwt_unix.sleep 0.25 in
    let victim =
      List.find (fun p -> p.Peer.addr = "127.8.0.1") pm.Peer_manager.peers
    in
    let* () = Peer_manager.remove_peer pm victim.Peer.id in
    let* recovered =
      wait_until ~timeout_s:3.0 (fun () ->
        Peer_manager.outbound_peer_count pm >= 8)
    in
    Alcotest.(check bool)
      "refilled to 8 despite colliding netgroups and dead candidates"
      true recovered;
    Alcotest.(check int) "outbound count stays at max_outbound" 8
      (Peer_manager.outbound_peer_count pm);
    Lwt.return_unit)

(* 3. Racing parallel dials must never overshoot max_outbound or duplicate
      outbound /16 netgroups. *)
let test_parallel_refill_respects_max_outbound () =
  with_client_and_server (fun pm _server_pm server_port ->
    let open Lwt.Syntax in
    let* () = connect_initial pm ~server_port ~n:7 in
    for i = 9 to 16 do
      add_candidate pm ~addr:(Printf.sprintf "127.%d.0.1" i) ~port:server_port
    done;
    pm.Peer_manager.running <- true;
    Lwt.async (fun () -> Peer_manager.maintain_connections pm);
    let* () = Lwt_unix.sleep 0.2 in
    let victim = List.hd pm.Peer_manager.peers in
    let* () = Peer_manager.remove_peer pm victim.Peer.id in
    let* recovered =
      wait_until ~timeout_s:2.5 (fun () ->
        Peer_manager.outbound_peer_count pm >= 8)
    in
    Alcotest.(check bool) "recovered to 8" true recovered;
    (* Wait a moment for any racing parallel dials to settle. *)
    let* () = Lwt_unix.sleep 0.5 in
    Alcotest.(check int) "never exceeds max_outbound" 8
      (Peer_manager.outbound_peer_count pm);
    let netgroups =
      List.map (fun p -> Peer_manager.netgroup_of p.Peer.addr)
        pm.Peer_manager.peers
      |> List.sort_uniq String.compare
    in
    Alcotest.(check int) "all 8 outbound peers have distinct /16 netgroups" 8
      (List.length netgroups);
    Lwt.return_unit)

(* 4. Repeated churn recovers promptly to 8 after each drop. *)
let test_repeated_churn_recovers () =
  with_client_and_server (fun pm _server_pm server_port ->
    let open Lwt.Syntax in
    let* () = connect_initial pm ~server_port ~n:8 in
    for i = 9 to 18 do
      add_candidate pm ~addr:(Printf.sprintf "127.%d.0.1" i) ~port:server_port
    done;
    pm.Peer_manager.running <- true;
    Lwt.async (fun () -> Peer_manager.maintain_connections pm);
    let* () = Lwt_unix.sleep 0.25 in
    let rec drop_n k =
      if k <= 0 then Lwt.return_unit
      else
        let victim = List.hd pm.Peer_manager.peers in
        let* () = Peer_manager.remove_peer pm victim.Peer.id in
        let* recovered =
          wait_until ~timeout_s:2.5 (fun () ->
            Peer_manager.outbound_peer_count pm >= 8)
        in
        Alcotest.(check bool)
          (Printf.sprintf "recovered after churn step %d" k)
          true recovered;
        Alcotest.(check int) "outbound count exact" 8
          (Peer_manager.outbound_peer_count pm);
        let* () = Lwt_unix.sleep 0.1 in
        drop_n (k - 1)
    in
    drop_n 3)

(* 5. Parallel full-relay refill overlapping block-relay maintenance with
      max_block_relay_only > 0 must finish with both pools full, every
      outbound /16 unique, and no duplicate (addr, port). *)
let test_parallel_full_and_block_relay_unique_netgroups () =
  Unix.putenv "CAMLCOIN_BIP324_V2_OUTBOUND" "0";
  Lwt_main.run
    (let open Lwt.Syntax in
     (* Delay accept #10 (the overlapping block-relay dial after 7 pre-connected
        peers + 2 full-relay refill dials) by 60ms so full-relay handshakes
        complete first if both entered the same /16 concurrently. *)
     let* (server_pm, server_port) =
       start_delayed_test_server
         ~delay_for_accept:(fun idx -> if idx = 10 then 0.06 else 0.0)
         ()
     in
     let pm =
       make_client_pm ~max_outbound:8 ~max_block_relay_only:2
         ~retry_delay:0.2 ()
     in
     Lwt.finalize
       (fun () ->
         (* Pre-connect 6 full-relay peers (127.1..127.6) and 1 block-relay
            peer (127.7), leaving 2 full-relay + 1 block-relay slots open. *)
         let* () = connect_initial pm ~server_port ~n:6 in
         let* () =
           Peer_manager.add_block_relay_peer pm "127.7.0.1" server_port
         in
         Alcotest.(check int) "initial full-relay count" 6
           (Peer_manager.outbound_peer_count pm);
         Alcotest.(check int) "initial block-relay count" 1
           (Peer_manager.block_relay_only_count pm);
         (* Two /16s (127.8 and 127.9) each have two addresses eligible at t=0,
            so an unreserved in-flight full-relay /16 leaves a sibling address
            in the same /16 visible to block-relay candidate selection.
            A 10th /16 (127.10) becomes eligible 50ms later to fill the
            remaining slot cleanly once 127.8 and 127.9 are reserved. *)
         add_candidate pm ~addr:"127.8.0.1" ~port:server_port;
         add_candidate pm ~addr:"127.8.0.2" ~port:server_port;
         add_candidate pm ~addr:"127.9.0.1" ~port:server_port;
         add_candidate pm ~addr:"127.9.0.2" ~port:server_port;
         let now = Unix.gettimeofday () in
         add_candidate ~last_attempt:(now -. 0.15) pm ~addr:"127.10.0.1"
           ~port:server_port;
         pm.Peer_manager.running <- true;
         Lwt.async (fun () -> Peer_manager.maintain_connections pm);
         let* both_full =
           wait_until ~timeout_s:3.5 (fun () ->
             Peer_manager.outbound_peer_count pm = 8
             && Peer_manager.block_relay_only_count pm = 2)
         in
         Alcotest.(check bool)
           "both full-relay (8) and block-relay (2) pools reach capacity"
           true both_full;
         (* Let any in-flight dials settle and re-check pool bounds + diversity. *)
         let* () = Lwt_unix.sleep 0.25 in
         Alcotest.(check int) "full-relay pool exact" 8
           (Peer_manager.outbound_peer_count pm);
         Alcotest.(check int) "block-relay pool exact" 2
           (Peer_manager.block_relay_only_count pm);
         let outbound_peers =
           List.filter
             (fun p -> p.Peer.direction = Peer.Outbound)
             pm.Peer_manager.peers
         in
         Alcotest.(check int) "total outbound peers" 10
           (List.length outbound_peers);
         let unique_endpoints =
           List.map (fun p -> (p.Peer.addr, p.Peer.port)) outbound_peers
           |> List.sort_uniq compare
         in
         Alcotest.(check int) "no duplicate (addr, port)" 10
           (List.length unique_endpoints);
         let unique_netgroups =
           List.map
             (fun p -> Peer_manager.netgroup_of p.Peer.addr)
             outbound_peers
           |> List.sort_uniq String.compare
         in
         Alcotest.(check int) "every outbound /16 is unique" 10
           (List.length unique_netgroups);
         Lwt.return_unit)
       (fun () ->
         let* () = Peer_manager.stop pm in
         Peer_manager.stop server_pm))

(* 6. Pre-bind reservation + post-handshake disconnect in add_block_relay_peer
      + remove_peer retains /16 while any outbound peer or in-flight dial still
      holds it. *)
let test_block_relay_post_handshake_and_remove_peer_retention () =
  Unix.putenv "CAMLCOIN_BIP324_V2_OUTBOUND" "0";
  Lwt_main.run
    (let open Lwt.Syntax in
     let* (fast_server, fast_port) = start_test_server () in
     let* (slow_server, slow_port) =
       start_delayed_test_server ~delay_for_accept:(fun _ -> 0.08) ()
     in
     (* Raw listener that holds accepted sockets mid-handshake until released. *)
     let hold_fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
     Lwt_unix.setsockopt hold_fd Unix.SO_REUSEADDR true;
     let* () =
       Lwt_unix.bind hold_fd (Unix.ADDR_INET (Unix.inet_addr_loopback, 0))
     in
     Lwt_unix.listen hold_fd 8;
     let hold_port =
       match Unix.getsockname (Lwt_unix.unix_file_descr hold_fd) with
       | Unix.ADDR_INET (_, p) -> p
       | Unix.ADDR_UNIX _ -> failwith "expected ADDR_INET"
     in
     let release_waiter, release_wakener = Lwt.wait () in
     Lwt.async (fun () ->
       Lwt.catch
         (fun () ->
           let* (cfd, _) = Lwt_unix.accept hold_fd in
           let* () = release_waiter in
           Lwt.catch (fun () -> Lwt_unix.close cfd) (fun _ -> Lwt.return_unit))
         (fun _ -> Lwt.return_unit));
     let pm = make_client_pm ~max_outbound:8 ~max_block_relay_only:2 () in
     Lwt.finalize
       (fun () ->
         (* Start a block-relay dial on slow_port; before it finishes handshake,
            its /16 must already be reserved and a duplicate dial to the same
            (addr, port) must be rejected. *)
         let bro_dial =
           Peer_manager.add_block_relay_peer pm "127.30.0.1" slow_port
         in
         Alcotest.(check bool)
           "in-flight block-relay dial reserves /16 before first bind"
           true
           (Peer_manager.would_violate_netgroup_diversity pm "127.30.0.9");
         (* Duplicate dial to the exact same (addr, port) must return immediately
            even via force_add_peer because (addr, port) is reserved in flight. *)
         let* () = Peer_manager.force_add_peer pm "127.30.0.1" slow_port in
         Alcotest.(check int)
           "in-flight block-relay (addr, port) reservation blocks duplicate dial"
           0 (List.length pm.Peer_manager.peers);
         (* Manual outbound peer in the same /16 completes handshake first while
            bro_dial is still handshaking; bro_dial must disconnect post-handshake. *)
         let* () = Peer_manager.force_add_peer pm "127.30.0.2" fast_port in
         let* () = bro_dial in
         Alcotest.(check int)
           "add_block_relay_peer disconnects when /16 taken during handshake"
           0 (Peer_manager.block_relay_only_count pm);
         (* Connect a second manual peer in 127.30, then drop the first: the
            surviving peer must keep 127.30 reserved in outbound_netgroups. *)
         let* () = Peer_manager.force_add_peer pm "127.30.0.3" fast_port in
         let p2 =
           List.find (fun p -> p.Peer.addr = "127.30.0.2") pm.Peer_manager.peers
         in
         let* () = Peer_manager.remove_peer pm p2.Peer.id in
         Alcotest.(check bool)
           "remove_peer retains /16 while survivor peer still holds it"
           true
           (Peer_manager.would_violate_netgroup_diversity pm "127.30.0.9");
         (* Start an in-flight dial in 127.30 on hold_port, then remove the last
            connected peer 127.30.0.3: the in-flight dial must keep 127.30 held. *)
         let inflight =
           Peer_manager.force_add_peer pm "127.30.0.4" hold_port
         in
         let p3 =
           List.find (fun p -> p.Peer.addr = "127.30.0.3") pm.Peer_manager.peers
         in
         let* () = Peer_manager.remove_peer pm p3.Peer.id in
         Alcotest.(check bool)
           "remove_peer retains /16 while in-flight dial still holds it"
           true
           (Peer_manager.would_violate_netgroup_diversity pm "127.30.0.9");
         (* Release the held socket so the in-flight dial fails and exits:
            now no peer and no dial holds 127.30, so the /16 must clear. *)
         Lwt.wakeup_later release_wakener ();
         let* () = inflight in
         Alcotest.(check bool)
           "/16 cleared once last outbound peer and in-flight dial exit"
           false
           (Peer_manager.would_violate_netgroup_diversity pm "127.30.0.9");
         Lwt.return_unit)
       (fun () ->
         (try Lwt.wakeup_later release_wakener () with _ -> ());
         let* () =
           Lwt.catch (fun () -> Lwt_unix.close hold_fd) (fun _ -> Lwt.return_unit)
         in
         let* () = Peer_manager.stop pm in
         let* () = Peer_manager.stop fast_server in
         Peer_manager.stop slow_server))

let () =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  Alcotest.run "outbound_peer_refill"
    [ ( "refill",
        [ Alcotest.test_case "immediate refill on disconnect" `Quick
            test_immediate_refill_on_disconnect;
          Alcotest.test_case
            "skips netgroup collisions and dead candidates" `Quick
            test_refill_skips_netgroup_collisions_and_dead_candidates;
          Alcotest.test_case "parallel refill respects max_outbound" `Quick
            test_parallel_refill_respects_max_outbound;
          Alcotest.test_case "repeated churn recovers promptly" `Quick
            test_repeated_churn_recovers;
          Alcotest.test_case
            "parallel full-relay and block-relay fill both pools with unique /16s"
            `Quick test_parallel_full_and_block_relay_unique_netgroups;
          Alcotest.test_case
            "block-relay post-handshake check and remove_peer netgroup retention"
            `Quick test_block_relay_post_handshake_and_remove_peer_retention ] ) ]
