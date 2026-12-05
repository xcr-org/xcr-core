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

//! Tests of guardian key registration on one node and on a second node that runs the same requests.

use std::collections::BTreeMap;

use super::*;
use xcr_contracts::guardian_keys::{GUARDIAN_ROTATION_DELAY_SECS, sign_guardian_registration};
use xcr_sdk::guardian_keys::DeviceGuardianKey;
use xcr_types::PocketState;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn ledger_with(tag: &str, seeds: &[[u8; 32]]) -> PersistentLedger {
    let dir = std::env::temp_dir().join(format!(
        "xcr-headless-node-guardian-family-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    for seed in seeds {
        let kp = xcr_contracts::keys::pocket_keypair(seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(50), xcr(50)),
            })
            .unwrap();
    }
    ledger
}

/// Runs `req` through the node's contract dispatch: `(accepted, changed_state, message)`.
fn run(ledger: &mut PersistentLedger, req: &NodeRpcRequest) -> (bool, bool, String) {
    let mut offers = BTreeMap::new();
    let mut fees = 0i64;
    let (resp, changed) =
        crate::contracts::execute_contract_rpc(req, ledger, &mut offers, &mut fees).unwrap();
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, changed, message),
        other => panic!("{other:?}"),
    }
}

fn registration(seed: &[u8; 32], generation: u32, root: Hash32, start: u64) -> NodeRpcRequest {
    let r = sign_guardian_registration(&crate::test_chain(), seed, generation, root, start);
    NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: r.tx_id,
        owner: r.owner,
        owner_pubkey: r.owner_pubkey,
        generation: r.generation,
        new_root: r.new_root,
        active_from_unix: r.active_from_unix,
        sig: r.sig,
    })
}

fn record(ledger: &PersistentLedger, owner: &Address) -> GuardianKeyWire {
    match guardian_key_record(ledger, owner) {
        NodeRpcResponse::GuardianKeyRecord(g) => g,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_restored_wallet_registers_a_fresh_guardian_key_and_a_stolen_guardian_key_cannot() {
    let seed = [0x31; 32];
    let owner = xcr_contracts::keys::pocket_keypair(&seed).address();
    let mut ledger = ledger_with("guardian", &[seed]);
    let now = now_unix();

    let first = DeviceGuardianKey::create(&seed, &owner, 1);
    let reg1 = registration(&seed, 1, first.root, now);
    assert!(run(&mut ledger, &reg1).0);
    let g = record(&ledger, &owner);
    assert!(g.registered);
    assert_eq!((g.generation, g.root), (1, first.root));
    // Sent again: nothing changes.
    assert!(!run(&mut ledger, &reg1).1);

    // Someone holding only the guardian key tries to register their own replacement.
    let thief_key = DeviceGuardianKey::create(&[0x99; 32], &owner, 2);
    let start = now + GUARDIAN_ROTATION_DELAY_SECS;
    let tx_id = guardian_register_digest(&crate::test_chain(), &owner, 2, &thief_key.root, start);
    let leaves =
        std::env::temp_dir().join(format!("xcr-headless-node-guardian-leaves-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&leaves);
    let mut store = xcr_sdk::FileLeafStore::open(&leaves).unwrap();
    store.register_new_key(&first.root).unwrap();
    let guardian_sig = first
        .authorize(&seed, &owner, tx_id.as_bytes(), &mut store)
        .unwrap();
    let forged = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id,
        owner,
        owner_pubkey: first.public_key(),
        generation: 2,
        new_root: thief_key.root,
        active_from_unix: start,
        sig: guardian_sig.to_bytes(),
    });
    let (ok, _, msg) = run(&mut ledger, &forged);
    assert!(!ok, "{msg}");
    // Another account's key can't either.
    let NodeRpcRequest::RegisterGuardianKey(mut w) =
        registration(&[0x32; 32], 2, thief_key.root, start)
    else {
        unreachable!()
    };
    w.owner = owner;
    assert!(!run(&mut ledger, &NodeRpcRequest::RegisterGuardianKey(w)).0);

    // The owner's replacement has to wait a day; the first key stays in force meanwhile.
    let second = DeviceGuardianKey::create(&seed, &owner, 2);
    assert!(!run(&mut ledger, &registration(&seed, 2, second.root, now)).0);
    assert!(!run(&mut ledger, &registration(&seed, 3, second.root, start)).0);
    let reg2 = registration(&seed, 2, second.root, start);
    assert!(run(&mut ledger, &reg2).0);
    let g = record(&ledger, &owner);
    assert_eq!(
        (g.generation, g.root, g.previous_root),
        (2, second.root, first.root)
    );
    let rec = GuardianRecord {
        generation: g.generation,
        root: g.root,
        active_from_unix: g.active_from_unix,
        previous_root: g.previous_root,
    };
    assert_eq!(rec.key_in_force(now), Some(first.root));
    assert_eq!(rec.key_in_force(start), Some(second.root));

    // Another node running the same registrations reaches the same state.
    let mut peer = ledger_with("guardian-peer", &[seed]);
    assert!(run(&mut peer, &reg1).0);
    assert!(run(&mut peer, &reg2).0);
    assert_eq!(record(&peer, &owner), record(&ledger, &owner));
    assert_eq!(peer.state_merkle_root(), ledger.state_merkle_root());
    let _ = std::fs::remove_dir_all(&leaves);
}

