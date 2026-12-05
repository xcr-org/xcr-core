// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //


//! Payment lanes end to end on a real daemon: a pre-signed payment waits for its time,
//! and a lane advance cancels the rest of a pre-signed schedule.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_get_balance, cli_init_wallet, cli_lane_advance, cli_presigned_broadcast,
    cli_presigned_prepare_not_before, cli_presigned_sign_offline,
    cli_shutdown_daemon,
};
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_node::run_node_daemon;
use xcr_sdk::{
    PresignedTransferV2, SubscriptionTerms,
    presign_subscription_schedule,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_LANES_DAEMON_DATADIR";
const TEST_NAME: &str = "lanes_on_a_real_daemon";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl DaemonGuard {
    fn wait_clean_exit(mut self) {
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_daemon(data_dir: &Path) -> DaemonGuard {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture"])
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0, "daemon exited");
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

struct Wallet {
    path: PathBuf,
    /// The seed the wallet's keys come from on this network.
    seed: [u8; 32],
    address: Address,
}

/// A new wallet, registered with the node. The command-line binary runs for Mainnet, where it
/// only opens wallets whose seed carries the current version mark, so the seed is a fresh one.
fn wallet(dir: &Path, name: &str, node: SocketAddr) -> Wallet {
    let path = dir.join(format!("{name}.wallet"));
    let (address, _) =
        cli_init_wallet(&WalletFile::new(&path), xcr_sdk::new_master_seed(), node).unwrap();
    Wallet {
        seed: xcr_cli::load_wallet_seed(&path).unwrap(),
        path,
        address,
    }
}

fn balance(w: &Wallet, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(&w.path), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

/// `(accepted, message)` of an operation's receipt.
fn receipt(r: std::io::Result<NodeRpcResponse>) -> (bool, String) {
    match r.unwrap() {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, message),
        other => panic!("expected a receipt, got {other:?}"),
    }
}

fn accepted(r: std::io::Result<NodeRpcResponse>) -> String {
    let (ok, message) = receipt(r);
    assert!(ok, "refused: {message}");
    message
}

fn refused(r: std::io::Result<NodeRpcResponse>) -> String {
    let (ok, message) = receipt(r);
    assert!(!ok, "accepted: {message}");
    message
}

/// Broadcasts a signed code `xcrpresigned2_<transfer>:<pubkey>:<signature>`.
fn broadcast(code: &str, node: SocketAddr) -> std::io::Result<NodeRpcResponse> {
    let (uri, signed) = code.split_once(':').unwrap();
    cli_presigned_broadcast(uri, signed, node)
}

/// Runs `xcr-cli <args> --wallet <wallet> --node <node>`: `(succeeded, stdout, stderr)`.
fn cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_xcr-cli"))
        .args(args)
        .arg("--devnet")
        .arg("--wallet")
        .arg(wallet)
        .arg("--node")
        .arg(node.to_string())
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// What follows `label` on the line of `output` that starts with it.
fn line_after<'a>(output: &'a str, label: &str) -> &'a str {
    output
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{output}"))
        .trim()
}

/// The next sequence number the node holds for `owner`'s lane.
fn lane_seq(owner: Address, lane_id: u32, node: SocketAddr) -> u64 {
    match xcr_net_link::rpc_call(
        node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        Duration::from_secs(8),
    )
    .unwrap()
    {
        NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } => next_lane_seq,
        other => panic!("{other:?}"),
    }
}

#[test]
fn lanes_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_lanes_trade_keys_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    let alice = wallet(&dir, "alice", node);
    let bob = wallet(&dir, "bob", node);
    let bob_hex = bob.address.to_string();
    // --- 1. A payment with an earliest time: refused early, settled later. ---
    let (a0, b0) = (balance(&alice, node), balance(&bob, node));
    let not_before = now() + 6;
    let uri = cli_presigned_prepare_not_before(
        &WalletFile::new(&alice.path),
        &bob_hex,
        5,
        xcr(2),
        not_before,
        node,
    )
    .unwrap();
    assert!(uri.starts_with("xcrpresigned2_"), "{uri}");
    assert_eq!(
        PresignedTransferV2::from_uri(&uri).unwrap().not_before_unix,
        not_before
    );
    let signed = cli_presigned_sign_offline(&WalletFile::new(&alice.path), &uri).unwrap();
    let why = refused(cli_presigned_broadcast(&uri, &signed, node));
    assert!(why.contains("can't be made yet"), "{why}");
    assert!(
        now() < not_before,
        "the machine was too slow for this check"
    );
    assert_eq!(balance(&bob, node), b0, "nothing moved");
    assert_eq!(balance(&alice, node), a0, "no fee for a refusal");
    assert_eq!(lane_seq(alice.address, 5, node), 0);

    // The same signed payment, once seals are dated at or after its time. A seal's time may
    // trail this machine's clock by a moment, so it is sent until a seal takes it.
    let mut settled = false;
    for _ in 0..40 {
        if now() >= not_before {
            let (ok, message) = receipt(cli_presigned_broadcast(&uri, &signed, node));
            if ok {
                settled = true;
                break;
            }
            assert!(message.contains("can't be made yet"), "{message}");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(settled, "the payment never settled after its time");
    assert_eq!(balance(&bob, node), b0.checked_add(xcr(2)).unwrap());
    assert_eq!(
        balance(&alice, node),
        a0.checked_sub(xcr(2)).unwrap().checked_sub(fee()).unwrap()
    );
    assert_eq!(lane_seq(alice.address, 5, node), 1);
    // It settles once.
    let why = refused(cli_presigned_broadcast(&uri, &signed, node));
    assert!(why.contains("already settled"), "{why}");

    // --- 2. A subscription of three payments; a lane advance cancels the last two. ---
    let schedule = presign_subscription_schedule(
        &xcr_cli::cli_chain(),
        &alice.seed,
        &SubscriptionTerms {
            recipient: bob.address,
            lane_id: 9,
            first_lane_seq: lane_seq(alice.address, 9, node),
            amount: xcr(1),
            fee: fee(),
            first_not_before_unix: now().saturating_sub(10),
            interval_secs: 1,
            count: 3,
        },
    )
    .unwrap();
    let codes = schedule.codes();
    let (a1, b1) = (balance(&alice, node), balance(&bob, node));
    // The second payment cannot jump ahead of the first.
    let why = refused(broadcast(&codes[1], node));
    assert!(why.contains("lane sequence"), "{why}");
    accepted(broadcast(&codes[0], node));
    assert_eq!(balance(&bob, node), b1.checked_add(xcr(1)).unwrap());

    let cancel_seq = schedule.cancel_seq().unwrap();
    // Bob cannot move Alice's lane: his own lane 9 moves instead, and hers stays.
    accepted(cli_lane_advance(
        &WalletFile::new(&bob.path),
        9,
        cancel_seq,
        node,
    ));
    assert_eq!(lane_seq(alice.address, 9, node), 1);

    let message = accepted(cli_lane_advance(
        &WalletFile::new(&alice.path),
        9,
        cancel_seq,
        node,
    ));
    assert!(message.contains("cancelled"), "{message}");
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);
    // It cost Alice the payment she let through, its fee, and the fee of the advance.
    assert_eq!(
        balance(&alice, node),
        a1.checked_sub(xcr(1))
            .unwrap()
            .checked_sub(fee())
            .unwrap()
            .checked_sub(fee())
            .unwrap()
    );
    for cancelled in &codes[1..] {
        let why = refused(broadcast(cancelled, node));
        assert!(why.contains("lane sequence"), "{why}");
    }
    assert_eq!(
        balance(&bob, node),
        b1.checked_add(xcr(1)).unwrap().checked_sub(fee()).unwrap()
    );
    // The same advance again, and a move backwards, change nothing.
    refused(cli_lane_advance(
        &WalletFile::new(&alice.path),
        9,
        cancel_seq,
        node,
    ));
    let why = refused(cli_lane_advance(&WalletFile::new(&alice.path), 9, 1, node));
    assert!(why.contains("only move forward"), "{why}");
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);
    // --- The same lane commands from the command line. ---
    let (ok, out, err) = cli(
        &alice.path,
        node,
        &[
            "presigned-prepare",
            "--to",
            &bob_hex,
            "--lane",
            "6",
            "--amount",
            "1",
            "--not-before",
            "1",
        ],
    );
    assert!(ok, "{err}");
    let unsigned = line_after(&out, "Unsigned pre-signed transfer:").to_owned();
    assert!(unsigned.starts_with("xcrpresigned2_"), "{unsigned}");
    let (ok, out, err) = cli(
        &alice.path,
        node,
        &["presigned-sign", "--unsigned", &unsigned],
    );
    assert!(ok, "{err}");
    let signed_cli = line_after(&out, "Signed pre-signed transfer:").to_owned();
    let b_cli = balance(&bob, node);
    let (ok, out, err) = cli(
        &bob.path,
        node,
        &[
            "presigned-broadcast",
            "--unsigned",
            &unsigned,
            "--signed",
            &signed_cli,
        ],
    );
    assert!(ok, "{err}");
    assert!(out.contains("Pre-signed transfer settled: true"), "{out}");
    assert_eq!(balance(&bob, node), b_cli.checked_add(xcr(1)).unwrap());

    let (ok, out, err) = cli(
        &alice.path,
        node,
        &["lane-advance", "--lane", "6", "--to", "5"],
    );
    assert!(ok, "{err}");
    assert!(out.contains("Lane Advanced  : true"), "{out}");
    assert_eq!(lane_seq(alice.address, 6, node), 5);
    let (ok, out, _) = cli(
        &alice.path,
        node,
        &["lane-advance", "--lane", "6", "--to", "2"],
    );
    assert!(ok && out.contains("Lane Advanced  : false"), "{out}");
    let (ok, _, err) = cli(&alice.path, node, &["lane-advance", "--lane", "6"]);
    assert!(!ok && err.contains("--to <SEQ>"), "{err}");
    // --- 4. Restart: the lane, the band and the day's usage are all still there. ---
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);
    assert_eq!(lane_seq(alice.address, 5, node), 1);
    for cancelled in &codes[1..] {
        refused(broadcast(cancelled, node));
    }
    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
