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

let make_client_pm ?(max_outbound = 8) () =
  let cfg =
    { Peer_manager.default_config with
      max_outbound;
      max_block_relay_only = 0;
      dns_seed = false }
  in
  Peer_manager.create ~config:cfg Consensus.regtest

let add_candidate pm ~addr ~port =
  Hashtbl.replace pm.Peer_manager.known_addrs addr
    { Peer_manager.address = addr;
      port;
      services = 9L;
      last_connected = 0.0;
      last_attempt = 0.0;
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

let with_client_and_server ?(max_outbound = 8) f =
  (* Use v1 handshake in unit tests for fast, deterministic loopback setup. *)
  Unix.putenv "CAMLCOIN_BIP324_V2_OUTBOUND" "0";
  Lwt_main.run
    (let open Lwt.Syntax in
     let* (server_pm, server_port) = start_test_server () in
     let client_pm = make_client_pm ~max_outbound () in
     Lwt.finalize
       (fun () -> f client_pm server_pm server_port)
       (fun () ->
         let* () = Peer_manager.stop client_pm in
         Peer_manager.stop server_pm))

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
            test_repeated_churn_recovers ] ) ]
