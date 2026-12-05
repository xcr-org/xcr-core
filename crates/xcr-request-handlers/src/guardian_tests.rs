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

//! The guardian and Family Pocket operations as pure functions, judged at the seal's time
//! they are given: a guardian key registration and a limited key change each write one record
//! and charge no fee.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::guardian_keys::{GUARDIAN_ROTATION_DELAY_SECS, sign_guardian_registration};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_net_protocol::rpc_family_guardian::GuardianRegistrationWire;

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

fn registration(chain: &ChainDomain, generation: u32, root: Hash32, start: u64) -> NodeRpcRequest {
    let r = sign_guardian_registration(chain, &OWNER, generation, root, start);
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

fn receipt(outcome: Option<Outcome>) -> (bool, String) {
    match outcome {
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        })) => (accepted, message),
        other => panic!("{other:?}"),
    }
}

/// The first guardian key is in force at once; a replacement must start a day after the
/// seal's time, and then writes one record with no fee.
#[test]
fn a_replacement_guardian_key_waits_a_day_from_the_seal() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(NOW);
    let mut state = with_owner();
    let first = registration(&chain, 1, Hash32::from_bytes([7; 32]), NOW);
    let Some(Outcome::Write(change)) = crate::execute(&chain, &first, &state, &ctx) else {
        panic!("the first key registers");
    };
    assert!(change.fees.is_empty());
    let [WalRecord::UpsertGuardianKey { .. }] = change.records.as_slice() else {
        panic!("one guardian key record");
    };
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    // Repeated: accepted, and nothing written.
    assert_eq!(
        receipt(crate::execute(&chain, &first, &state, &ctx)),
        (true, "guardian key already registered".to_owned())
    );
    let early = registration(&chain, 2, Hash32::from_bytes([8; 32]), NOW);
    assert!(!receipt(crate::execute(&chain, &early, &state, &ctx)).0);
    let later = registration(
        &chain,
        2,
        Hash32::from_bytes([8; 32]),
        NOW + GUARDIAN_ROTATION_DELAY_SECS,
    );
    assert!(matches!(
        crate::execute(&chain, &later, &state, &ctx),
        Some(Outcome::Write(_))
    ));
}
