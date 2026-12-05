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

//! Lane payments and bundles as pure functions: one record each, the lane's next number, the
//! fee split under each supply rule, and a bundle that writes nothing when its guard trips.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::bundles::{
    BundleOp,
    sign_bundle,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, PocketState};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn with_pockets(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            },
            true,
        );
    }
    state
}

/// A bundle's ops land in one record with one fee; a bundle whose net debit exceeds its guard
/// writes nothing.
#[test]
fn bundle_applies_all_ops_or_none() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let state = with_pockets(&[[1; 32], [2; 32], [3; 32]]);
    let ops = [
        BundleOp::TransferXcr {
            to: pocket_keypair(&[2; 32]).address(),
            amount: Amount::from_credits(2).unwrap(),
        },
        BundleOp::TransferXcr {
            to: pocket_keypair(&[3; 32]).address(),
            amount: Amount::from_credits(4).unwrap(),
        },
    ];
    let request = |max_xcr_debit: Amount| {
        let (sender, sender_pubkey, ops_bytes, batch_id, sig65) =
            sign_bundle(&chain, &[1; 32], &ops, max_xcr_debit, ctx.min_fee, [5; 16]).unwrap();
        NodeRpcRequest::ExecuteBundle {
            batch_id,
            sender,
            sender_pubkey,
            ops_bytes,
            max_xcr_debit,
            fee: ctx.min_fee,
            salt: [5; 16],
            sig65,
        }
    };
    let net = Amount::from_credits(6)
        .unwrap()
        .checked_add(ctx.min_fee)
        .unwrap();
    let Some(Outcome::Write(change)) = crate::execute(&chain, &request(net), &state, &ctx) else {
        panic!("a bundle within its guard writes");
    };
    assert_eq!(change.records.len(), 1);
    assert_eq!(change.fees, vec![crate::charge_split(0, ctx.min_fee)]);
    let guarded = request(Amount::from_credits(6).unwrap());
    assert!(matches!(
        crate::execute(&chain, &guarded, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));
}
