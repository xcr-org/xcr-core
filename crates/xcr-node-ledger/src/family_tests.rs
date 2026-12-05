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

//! Tests of Family Pockets on one node and on a second node that runs the same requests.

use std::collections::BTreeMap;

use super::*;
use xcr_contracts::limited_keys::sign_limited_key_adjust;
use xcr_sdk::{
    family_pockets::ChildKey, family_pockets::issue_family_grant, family_pockets::sign_family_spend,
};
use xcr_types::{MIN_BASE_FEE_BITS, PocketState};

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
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

fn spend(
    child: &[u8; 32],
    key: &ChildKey,
    grant: &LimitedKeyGrant,
    to: Address,
    amount: Amount,
    salt: u8,
) -> NodeRpcRequest {
    let (spend_id, actor_sig65) = sign_family_spend(
        &crate::test_chain(),
        child,
        key,
        grant,
        to,
        amount,
        [salt; 16],
    )
    .unwrap();
    NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: grant.to_bytes(),
        session_id: grant.session_id,
        spend_id,
        recipient: to,
        amount,
        fee: fee(),
        spend_salt: [salt; 16],
        actor_pubkey: grant.session_pubkey,
        actor_sig65,
        sponsor: None,
    }
}

fn adjust(
    seed: &[u8; 32],
    grant: &LimitedKeyGrant,
    version: u32,
    cap: Amount,
    expiry: u64,
) -> NodeRpcRequest {
    let a = sign_limited_key_adjust(&crate::test_chain(), seed, grant, version, cap, expiry);
    NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
        tx_id: a.tx_id,
        grant_bytes: grant.to_bytes(),
        version,
        max_spend: cap,
        expiry_unix: expiry,
        owner_pubkey: a.owner_pubkey,
        sig: a.sig,
    })
}

fn pocket_record(ledger: &PersistentLedger, id: &Hash32) -> FamilyPocketWire {
    match family_pocket_record(ledger, id) {
        NodeRpcResponse::FamilyPocketRecord(f) => f,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_family_pocket_spends_within_its_cap_and_the_parent_changes_or_ends_it() {
    let parent = [0x41; 32];
    let child = [0x42; 32];
    let shop_seed = [0x43; 32];
    let shop = xcr_contracts::keys::pocket_keypair(&shop_seed).address();
    let mut ledger = ledger_with("family", &[parent, child, shop_seed]);
    let now = now_unix();
    let key = ChildKey::create();
    let grant = issue_family_grant(
        &crate::test_chain(),
        &parent,
        &key.public_key(&child),
        xcr(5),
        now + 86_400,
        [1; 32],
    )
    .unwrap();

    assert!(run(&mut ledger, &spend(&child, &key, &grant, shop, xcr(2), 1)).0);
    // Past the cap (fees count toward it).
    let (ok, _, msg) = run(&mut ledger, &spend(&child, &key, &grant, shop, xcr(3), 2));
    assert!(!ok, "{msg}");

    // The child can't raise its own cap.
    let by_child = adjust(&child, &grant, 1, xcr(100), now + 86_400);
    assert!(!run(&mut ledger, &by_child).0);
    // The parent raises it to 10: the same key now spends more.
    let raise = adjust(&parent, &grant, 1, xcr(10), now + 7 * 86_400);
    assert!(run(&mut ledger, &raise).0);
    assert!(run(&mut ledger, &spend(&child, &key, &grant, shop, xcr(3), 2)).0);
    // An old change can't be replayed or reused, and the end date can't be years away.
    assert!(
        !run(
            &mut ledger,
            &adjust(&parent, &grant, 1, xcr(50), now + 86_400)
        )
        .0
    );
    assert!(
        !run(
            &mut ledger,
            &adjust(&parent, &grant, 2, xcr(10), now + 400 * 86_400)
        )
        .0
    );

    let f = pocket_record(&ledger, &grant.session_id);
    let used = xcr(5).saturating_add(fee()).saturating_add(fee());
    assert_eq!(f.spent, used);
    assert_eq!(f.limits, Some((xcr(10), now + 7 * 86_400, 1)));
    assert_eq!(f.recent.len(), 2);
    assert_eq!(
        (f.recent[0].1, f.recent[0].2, f.recent[0].3),
        (shop, xcr(3), fee())
    );
    assert_eq!(f.recent[1].2, xcr(2));

    // Lowered below what's spent: nothing more goes out.
    assert!(
        run(
            &mut ledger,
            &adjust(&parent, &grant, 2, xcr(1), now + 86_400)
        )
        .0
    );
    let tiny = spend(&child, &key, &grant, shop, Amount::from_bits(1), 3);
    assert!(!run(&mut ledger, &tiny).0);

    // Ended: revoked, and it can't be changed any more.
    let (_, owner_pk, sig) = xcr_contracts::limited_keys::sign_limited_key_revoke(
        &crate::test_chain(),
        &parent,
        &grant.session_id,
    );
    let revoke = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: true,
        grant_bytes: grant.to_bytes(),
        session_id: grant.session_id,
        spend_id: Hash32::ZERO,
        recipient: Address::default(),
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        spend_salt: [0; 16],
        actor_pubkey: owner_pk,
        actor_sig65: sig,
        sponsor: None,
    };
    assert!(run(&mut ledger, &revoke).0);
    assert!(pocket_record(&ledger, &grant.session_id).revoked);
    assert!(
        !run(
            &mut ledger,
            &adjust(&parent, &grant, 3, xcr(20), now + 86_400)
        )
        .0
    );
}

#[test]
fn a_moved_end_date_is_enforced() {
    let parent = [0x51; 32];
    let child = [0x52; 32];
    let shop_seed = [0x53; 32];
    let shop = xcr_contracts::keys::pocket_keypair(&shop_seed).address();
    let mut ledger = ledger_with("family-expiry", &[parent, child, shop_seed]);
    let now = now_unix();
    let key = ChildKey::create();
    let grant = issue_family_grant(
        &crate::test_chain(),
        &parent,
        &key.public_key(&child),
        xcr(5),
        now + 86_400,
        [2; 32],
    )
    .unwrap();
    // The parent ends it early by moving the end date into the past.
    assert!(run(&mut ledger, &adjust(&parent, &grant, 1, xcr(5), now - 60)).0);
    let (ok, _, msg) = run(&mut ledger, &spend(&child, &key, &grant, shop, xcr(1), 1));
    assert!(!ok);
    assert!(msg.contains("expired"), "{msg}");
}
