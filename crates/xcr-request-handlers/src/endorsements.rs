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

//! Endorsements: issue one and revoke it.

use xcr_contracts::endorsements::{
    endorsement_issue_digest, endorsement_revoke_digest, verify_endorsement_sig_in,
};
use xcr_state::{LedgerState, StoredEndorsement, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_net_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `IssueOrRevokeEndorsement`: issues an endorsement of a subject for a fee, or lets its
/// endorser revoke it (free). One `UpsertDeedOrEndorsement` record.
pub fn issue_or_revoke_endorsement(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke,
        tx_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema,
        claim_commitment,
        expiry_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *endorsement_id,
            Amount::ZERO,
            "endorsement op already finalized",
        );
    }
    if *is_revoke {
        let Some(mut cur_att) = state.endorsements.get(endorsement_id).cloned() else {
            return reject(state, *endorsement_id, "endorsement not found");
        };
        if cur_att.revoked {
            return unchanged(
                state,
                *endorsement_id,
                Amount::ZERO,
                "endorsement already revoked",
            );
        }
        let expected = endorsement_revoke_digest(chain, endorser, endorsement_id);
        if cur_att.endorser != *endorser
            || expected != *tx_id
            || !verify_endorsement_sig_in(state, endorser_pubkey, endorser, tx_id, sig65)
        {
            return reject(state, *endorsement_id, "invalid endorsement revoke sig");
        }
        cur_att.revoked = true;
        return Change::receipt(
            vec![WalRecord::UpsertDeedOrEndorsement {
                tx_id: *tx_id,
                deed: None,
                endorsement: Some(cur_att),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            }],
            None,
            *endorsement_id,
            Amount::ZERO,
            "zero-PII endorsement revoked in 1-RTT",
        );
    }

    let expected = endorsement_issue_digest(
        chain,
        endorser,
        subject,
        schema,
        claim_commitment,
        *expiry_unix,
        *fee,
        salt,
    );
    if state.endorsements.contains_key(endorsement_id)
        || expected != *endorsement_id
        || *tx_id != *endorsement_id
        || schema.is_empty()
        || *fee < ctx.min_fee
        || !verify_endorsement_sig_in(
            state,
            endorser_pubkey,
            endorser,
            endorsement_id,
            sig65,
        )
    {
        return reject(state, *endorsement_id, "invalid endorsement issue");
    }
    let Some(cur_bal) = state.pockets.get(endorser).map(|p| p.state.balance) else {
        return reject(state, *endorsement_id, "endorser Pocket not found");
    };
    let Some(new_bal) = cur_bal.checked_sub(*fee) else {
        return reject(state, *endorsement_id, "insufficient fee");
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: None,
            endorsement: Some(StoredEndorsement {
                endorsement_id: *endorsement_id,
                endorser: *endorser,
                subject: *subject,
                schema: schema.clone(),
                claim_commitment: *claim_commitment,
                expiry_unix: *expiry_unix,
                revoked: false,
            }),
            pocket_updates: vec![(*endorser, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *endorsement_id,
        Amount::ZERO,
        format!("issued endorsement `{schema}` for {}", subject.short_hex()),
    )
}
