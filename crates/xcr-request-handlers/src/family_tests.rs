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

//! A limited key change as a pure function, judged at the seal's time it is given: one record,
//! and no fee.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::limited_keys::{LimitedKeyGrant, sign_limited_key_adjust};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_net_protocol::rpc_family_guardian::LimitedKeyAdjustWire;

use crate::family::MAX_LIMITED_KEY_LIFETIME_SECS;
use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const OWNER: [u8; 32] = [1; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_owner() -> LedgerState {
    let mut state = LedgerState::new();
    let kp = pocket_keypair(&OWNER);
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(xcr(50), xcr(50)),
        },
        true,
    );
    state
}

fn ctx(now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
}

fn receipt(outcome: Option<Outcome>) -> (bool, String) {
    match outcome {
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        })) => (accepted, message),
        other => panic!("{other:?}"),
    }
}

/// A limited key's end date may move at most a year past the seal's time.
#[test]
fn a_limited_key_change_is_bounded_by_the_seal_time() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_owner();
    let grant = LimitedKeyGrant::issue(&chain, &OWNER, xcr(5), None, NOW + 3_600, [3; 32]).unwrap();
    let adjust = |expiry: u64| {
        let a = sign_limited_key_adjust(&chain, &OWNER, &grant, 1, xcr(9), expiry);
        NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
            tx_id: a.tx_id,
            grant_bytes: grant.to_bytes(),
            version: 1,
            max_spend: xcr(9),
            expiry_unix: expiry,
            owner_pubkey: a.owner_pubkey,
            sig: a.sig,
        })
    };
    let far = adjust(NOW + MAX_LIMITED_KEY_LIFETIME_SECS + 1);
    assert_eq!(
        receipt(crate::execute(&chain, &far, &state, &ctx(NOW))),
        (false, "rejected: end date more than a year away".to_owned())
    );
    // A seal one second later accepts the same change.
    let Some(Outcome::Write(change)) = crate::execute(&chain, &far, &state, &ctx(NOW + 1)) else {
        panic!("the change is within a year of this seal");
    };
    assert!(change.fees.is_empty());
    let [WalRecord::UpsertLimitedKeyLimits { limits, .. }] = change.records.as_slice() else {
        panic!("one limits record");
    };
    assert_eq!((limits.max_spend, limits.version), (xcr(9), 1));
}
