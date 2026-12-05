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

//! Guardian key registrations (RPC tags 120-121).
//!
//! `RegisterGuardianKey`: an account registers a fresh vault guardian key, signed by its
//! hybrid account key. The first key is in force at once; a replacement waits
//! [`GUARDIAN_ROTATION_DELAY_SECS`] (`xcr_sdk::guardian_keys`).
//! `GetGuardianKey` reads the key that is stored.

#[cfg(doc)]
use xcr_contracts::guardian_keys::GUARDIAN_ROTATION_DELAY_SECS;
use xcr_contracts::guardian_keys::{
    GuardianRecord, guardian_register_digest, verify_guardian_registration_sig_in,
};
use xcr_state::{LedgerState, StoredGuardianKey, WalRecord};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_net_protocol::rpc_family_guardian::{GuardianKeyWire, GuardianRegistrationWire};

use crate::{Change, Ctx, Outcome, reject, unchanged};

/// The guardian registration and the read of the stored key.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => register_guardian_key(chain, r, state, ctx),
        NodeRpcRequest::GetGuardianKey { owner } => {
            Outcome::Answer(guardian_key_record(state, owner))
        }
        _ => unreachable!("dispatched by request type"),
    }
}

/// The guardian record a stored guardian key stands for.
pub const fn to_record(k: &StoredGuardianKey) -> GuardianRecord {
    GuardianRecord {
        generation: k.generation,
        root: k.root,
        active_from_unix: k.active_from_unix,
        previous_root: k.previous_root,
    }
}

/// Answers `GetGuardianKey`.
pub fn guardian_key_record(state: &LedgerState, owner: &Address) -> NodeRpcResponse {
    let wire = match state.guardian_key(owner) {
        Some(k) => GuardianKeyWire {
            owner: *owner,
            registered: true,
            generation: k.generation,
            root: k.root,
            active_from_unix: k.active_from_unix,
            previous_root: k.previous_root,
        },
        None => GuardianKeyWire {
            owner: *owner,
            ..GuardianKeyWire::default()
        },
    };
    NodeRpcResponse::GuardianKeyRecord(wire)
}

fn register_guardian_key(
    chain: &ChainDomain,
    r: &GuardianRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "guardian key already registered",
        );
    }
    let expected = guardian_register_digest(
        chain,
        &r.owner,
        r.generation,
        &r.new_root,
        r.active_from_unix,
    );
    // Only the account's own hybrid key may register: never a guardian key, so a stolen
    // guardian key can't replace the guardian.
    if expected != r.tx_id
        || !verify_guardian_registration_sig_in(state, &r.owner, &r.owner_pubkey, &r.tx_id, &r.sig)
    {
        return reject(
            state,
            r.tx_id,
            "guardian key registration must be signed by the account key",
        );
    }
    if !state.pockets.contains_key(&r.owner) {
        return reject(state, r.tx_id, "account not found");
    }
    let prev = state.guardian_key(&r.owner).map(to_record);
    if let Err(e) =
        GuardianRecord::check_start_time(prev.as_ref(), r.active_from_unix, ctx.now_unix)
    {
        return reject(state, r.tx_id, &e.to_string());
    }
    let next = match GuardianRecord::after_registration(
        prev.as_ref(),
        r.generation,
        r.new_root,
        r.active_from_unix,
    ) {
        Ok(n) => n,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    let msg = if prev.is_none() {
        format!("guardian key {} registered and in force", next.generation)
    } else {
        format!(
            "guardian key {} registered; it takes over at {} (unix)",
            next.generation, next.active_from_unix
        )
    };
    Change::receipt(
        vec![WalRecord::UpsertGuardianKey {
            tx_id: r.tx_id,
            key: StoredGuardianKey {
                owner: r.owner,
                generation: next.generation,
                root: next.root,
                active_from_unix: next.active_from_unix,
                previous_root: next.previous_root,
            },
        }],
        None,
        r.tx_id,
        Amount::ZERO,
        msg,
    )
}
