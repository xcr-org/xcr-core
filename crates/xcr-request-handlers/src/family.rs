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

//! Family Pockets: a limited key's cap and end date, and the record of what it spent
//! (RPC tags 122-123).

use xcr_contracts::limited_keys::{
    LimitedKeyGrant, limited_key_adjust_digest, verify_limited_key_adjust_sig_in,
};
use xcr_state::{LedgerState, StoredLimitedKeyLimits, WalRecord};
use xcr_types::{Amount, ChainDomain, Hash32};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_net_protocol::rpc_family_guardian::{
    FamilyPocketWire, LimitedKeyAdjustWire, MAX_FAMILY_POCKET_SPENDS,
};

use crate::{Change, Ctx, Outcome, reject, unchanged};

/// Furthest ahead a limited key's end date may be moved: a year (like a new limited key).
pub const MAX_LIMITED_KEY_LIFETIME_SECS: u64 = 366 * 86_400;

/// A limited-key change and the Family Pocket record.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    match req {
        NodeRpcRequest::AdjustLimitedKey(a) => adjust_limited_key(chain, a, state, ctx),
        NodeRpcRequest::GetFamilyPocket { session_id } => {
            Outcome::Answer(family_pocket_record(state, session_id))
        }
        _ => unreachable!("dispatched by request type"),
    }
}

fn adjust_limited_key(
    chain: &ChainDomain,
    a: &LimitedKeyAdjustWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&a.tx_id) {
        return unchanged(
            state,
            a.tx_id,
            Amount::ZERO,
            "limited key change already applied",
        );
    }
    let Some(grant) = LimitedKeyGrant::from_bytes_in(state, chain, &a.grant_bytes) else {
        return reject(state, a.tx_id, "invalid limited key grant");
    };
    let expected = limited_key_adjust_digest(
        chain,
        &grant.session_id,
        a.version,
        a.max_spend,
        a.expiry_unix,
    );
    if expected != a.tx_id
        || !verify_limited_key_adjust_sig_in(state, &grant, &a.owner_pubkey, &a.tx_id, &a.sig)
    {
        return reject(state, a.tx_id, "only the limited key's owner can change it");
    }
    if a.max_spend.is_zero() {
        return reject(
            state,
            a.tx_id,
            "the cap must be more than zero (revoke the key to end it)",
        );
    }
    if state
        .session_states
        .get(&grant.session_id)
        .is_some_and(|s| s.revoked)
    {
        return reject(state, a.tx_id, "limited key was revoked");
    }
    let current = state
        .limited_key_limits
        .get(&grant.session_id)
        .map_or(0, |l| l.version);
    if a.version <= current {
        return reject(
            state,
            a.tx_id,
            &format!("an older change (newest is version {current})"),
        );
    }
    if a.expiry_unix > ctx.now_unix.saturating_add(MAX_LIMITED_KEY_LIFETIME_SECS) {
        return reject(state, a.tx_id, "end date more than a year away");
    }
    Change::receipt(
        vec![WalRecord::UpsertLimitedKeyLimits {
            tx_id: a.tx_id,
            limits: StoredLimitedKeyLimits {
                session_id: grant.session_id,
                max_spend: a.max_spend,
                expiry_unix: a.expiry_unix,
                version: a.version,
            },
        }],
        None,
        a.tx_id,
        Amount::ZERO,
        format!(
            "limited key cap now {} until {} (unix)",
            a.max_spend.format_symbolic(),
            a.expiry_unix
        ),
    )
}

/// Answers `GetFamilyPocket`.
pub fn family_pocket_record(state: &LedgerState, session_id: &Hash32) -> NodeRpcResponse {
    let (spent, revoked) = state
        .session_states
        .get(session_id)
        .map_or((Amount::ZERO, false), |s| (s.cumulative_spent, s.revoked));
    let limits = state
        .limited_key_limits
        .get(session_id)
        .map(|l| (l.max_spend, l.expiry_unix, l.version));
    let recent = state
        .limited_key_recent_spends(session_id)
        .map(|notes| {
            notes
                .iter()
                .take(MAX_FAMILY_POCKET_SPENDS)
                .map(|n| (n.spend_id, n.recipient, n.amount, n.fee, n.unix))
                .collect()
        })
        .unwrap_or_default();
    NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire {
        session_id: *session_id,
        spent,
        revoked,
        limits,
        recent,
    })
}
