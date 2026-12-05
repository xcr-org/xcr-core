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

//! Bitcoin header-chain genesis proof and the pre-2027 mainnet standby gate,
//! across a real multi-process mesh.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::vault_cli::{unlock_genesis_with_headers, unlock_genesis_with_headers_hex};
use xcr_cli::{cli_shutdown_daemon, cli_unlock_mainnet_genesis};
use xcr_consensus::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_UNIX, MAX_GENESIS_CHAIN_HEADERS,
    NetworkProfile, RuleSchedule, VerifiableGenesisBeacon,
};
use xcr_net_link::NodeRpcResponse;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
const ENV_MESH_DIR: &str = "XCR_TEST_C4_MESH_DIR";
const ENV_MESH_SEED: &str = "XCR_TEST_C4_MESH_SEED";
const ENV_MESH_NET: &str = "XCR_TEST_C4_MESH_NET";

struct PeerGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl PeerGuard {
    fn shutdown(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn child_peer_entrypoint() -> bool {
    let Ok(dir) = env::var(ENV_MESH_DIR) else {
        return false;
    };
    let net = match env::var(ENV_MESH_NET).as_deref() {
        Ok("mainnet") => NetworkProfile::Mainnet,
        _ => NetworkProfile::LocalDevnet,
    };
    let seed_peers = env::var(ENV_MESH_SEED)
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.parse().unwrap()])
        .unwrap_or_default();
    let rules = Some(RuleSchedule::for_network(net));
    run_mesh_peer(MeshPeerConfig {
        network: net,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers,
        min_quorum_peers: 1,
        epoch_interval: Duration::from_millis(900),
        rules,
    })
    .unwrap();
    true
}

fn spawn_peer(test_name: &str, dir: &Path, net: &str, seed: Option<SocketAddr>) -> PeerGuard {
    fs::create_dir_all(dir).unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(ENV_MESH_DIR, dir.as_os_str())
        .env(ENV_MESH_NET, net)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_MESH_SEED, s.to_string());
    }
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = PeerGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "mesh peer exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn bitcoin_header_chain_genesis_proof_and_pre_2027_mainnet_standby_gate() {
    if child_peer_entrypoint() {
        return;
    }
    // A synthetic Bitcoin chain on a synthetic checkpoint: two blocks before midnight, the
    // crossing block, and six confirmations.
    let rules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };
    let g = MAINNET_GENESIS_UNIX as u32;
    let checkpoint =
        BitcoinCheckpoint::mine_for_test(967_000, g - 86_400, g - 386_400, 0x2000_ffff, 0, 0x41);
    let times: Vec<u32> = [-1_200i64, -600, 15, 600, 1_200, 1_800, 2_400, 3_000, 3_600]
        .iter()
        .map(|off| (i64::from(g) + off) as u32)
        .collect();
    let proof = BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &times, 0x42);
    let later = MAINNET_GENESIS_UNIX + 2 * 3_600;
    let (b1, crossing) =
        VerifiableGenesisBeacon::from_bitcoin_header_chain(later, &proof, &checkpoint, &rules)
            .expect("a checkpointed, 6-confirmed Bitcoin header chain must verify after genesis");
    assert_eq!(crossing.index, 2);
    let mut b2 = b1.clone();
    b2.public_headline = "Different local memo cannot fork Epoch 0 seed!".to_owned();
    assert_eq!(
        b1.derive_epoch0_seed(),
        b2.derive_epoch0_seed(),
        "Epoch 0 seed must depend strictly on the Bitcoin crossing block, never free-text memo"
    );

    // Tampering with 1 bit of any header must fail the SHA-256d PoW / linkage check:
    let mut tampered = proof.clone();
    tampered.headers[2][10] ^= 0x01;
    assert!(
        VerifiableGenesisBeacon::from_bitcoin_header_chain(later, &tampered, &checkpoint, &rules)
            .is_err()
    );
    // Mainnet's own verifier takes no checkpoint from its caller, so it refuses this chain
    // whenever it is asked:
    assert!(VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(later, &proof).is_err());

    // The command-line parser refuses the old 320-character header pair before any network use:
    let old_pair_hex = xcr_types::hex_encode(&proof.to_bytes()[..160]);
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        unlock_genesis_with_headers_hex(&old_pair_hex, nowhere)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );

    // Live Mainnet standby peer before 2027-01-01T00:00:00Z refuses premature unlock, and
    // refuses a chain that is not built on its compiled-in checkpoint:
    if now_secs() < MAINNET_GENESIS_UNIX {
        let dir = env::temp_dir().join(format!("xcr_c4_mainnet_standby_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let peer = spawn_peer(
            "bitcoin_header_chain_genesis_proof_and_pre_2027_mainnet_standby_gate",
            &dir.join("p0"),
            "mainnet",
            None,
        );
        let standby_seed =
            match unlock_genesis_with_headers(proof.headers.clone(), peer.addr).unwrap() {
                NodeRpcResponse::GenesisUnlocked {
                    unlocked,
                    epoch0_seed,
                    ..
                } => {
                    assert!(
                        !unlocked,
                        "Mainnet standby must stay locked before 2027-01-01 UTC"
                    );
                    epoch0_seed
                }
                other => panic!("expected GenesisUnlocked reply, got {other:?}"),
            };
        // The same chain as hexadecimal, and a bare Bitcoin block hash: both refused, and the
        // node's seed is the same afterwards.
        let combined_hex = xcr_types::hex_encode(&proof.to_bytes());
        let replies = [
            unlock_genesis_with_headers_hex(&combined_hex, peer.addr).unwrap(),
            cli_unlock_mainnet_genesis(
                &crossing.block_hash.to_hex(),
                "a block hash is not a proof",
                peer.addr,
            )
            .unwrap(),
        ];
        for reply in replies {
            match reply {
                NodeRpcResponse::GenesisUnlocked {
                    unlocked,
                    epoch0_seed,
                    ..
                } => {
                    assert!(!unlocked);
                    assert_eq!(epoch0_seed, standby_seed);
                }
                other => panic!("expected GenesisUnlocked reply, got {other:?}"),
            }
        }
        // A chain of the largest permitted size (46 KB, sent as fragments) reaches the node
        // and is answered the same way; one header more is refused before it is sent.
        let mut long_times = times.clone();
        long_times
            .extend((0..MAX_GENESIS_CHAIN_HEADERS - times.len()).map(|i| g + 3_700 + i as u32));
        let longest =
            BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &long_times, 0x43);
        assert_eq!(longest.len(), MAX_GENESIS_CHAIN_HEADERS);
        match unlock_genesis_with_headers(longest.headers.clone(), peer.addr).unwrap() {
            NodeRpcResponse::GenesisUnlocked {
                unlocked,
                epoch0_seed,
                message,
                ..
            } => {
                assert!(!unlocked);
                assert_eq!(epoch0_seed, standby_seed);
                if MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
                    assert!(
                        message.contains("no pinned Bitcoin genesis checkpoint"),
                        "{message}"
                    );
                }
            }
            other => panic!("expected GenesisUnlocked reply, got {other:?}"),
        }
        let mut too_long = longest.headers;
        too_long.push([0u8; 80]);
        assert_eq!(
            unlock_genesis_with_headers(too_long, peer.addr)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(
            !dir.join("p0").join("genesis_headers.bin").exists(),
            "a refused proof must not be kept"
        );
        peer.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
