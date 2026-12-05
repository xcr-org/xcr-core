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

//! Deeds: list them, look one up, and issue or transfer one.

use xcr_contracts::deeds::{
    deed_issue_digest, deed_transfer_digest, verify_deed_sig_in,
};
use xcr_state::{LedgerState, StoredDeed, WalRecord};
use xcr_types::{Amount, ChainDomain, Hash32};
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `GetDeedsAndEndorsements`: up to 32 deeds owned by, and 32 endorsements of or by, an
/// address (or anyone's), with the address's next sequence number on `lane_id`.
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetDeedsAndEndorsements {
        owner_or_subject,
        lane_id,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let next_lane_seq = owner_or_subject
        .and_then(|o| state.lane_nonces.get(&(o, *lane_id)).copied())
        .unwrap_or(0);
    let deeds = state
        .deeds
        .values()
        .filter(|a| owner_or_subject.is_none_or(|o| a.owner == o))
        .take(32)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .collect();
    let endorsements = state
        .endorsements
        .values()
        .filter(|att| owner_or_subject.is_none_or(|s| att.subject == s || att.endorser == s))
        .take(32)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq,
        deeds,
        endorsements,
    })
}

/// `LookupDeedOrEndorsement`: one deed or endorsement by id, for checking a deed someone offers
/// you or an endorsement someone shows you.
pub fn lookup(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::LookupDeedOrEndorsement { id } = req else {
        unreachable!("dispatched by request type")
    };
    Outcome::Answer(lookup_deed_or_endorsement(state, id))
}

fn lookup_deed_or_endorsement(state: &LedgerState, id: &Hash32) -> NodeRpcResponse {
    let deeds = state
        .deeds
        .get(id)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .into_iter()
        .collect();
    let endorsements = state
        .endorsements
        .get(id)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .into_iter()
        .collect();
    NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq: 0,
        deeds,
        endorsements,
    }
}

/// `IssueOrTransferDeed`: mints a 1-of-1 deed to a recipient, or moves the actor's deed to one.
/// One `UpsertDeedOrEndorsement` record.
pub fn issue_or_transfer_deed(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::IssueOrTransferDeed {
        is_transfer,
        tx_id,
        deed_id,
        actor,
        actor_pubkey,
        recipient,
        collection,
        title,
        content_hash,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(state, *deed_id, Amount::ZERO, "deed op already finalized");
    }
    if *fee < ctx.min_fee || !state.pockets.contains_key(recipient) {
        return reject(state, *tx_id, "invalid fee or recipient");
    }
    let Some(cur_bal) = state.pockets.get(actor).map(|p| p.state.balance) else {
        return reject(state, *tx_id, "actor Pocket not found");
    };
    let Some(new_bal) = cur_bal.checked_sub(*fee) else {
        return reject(state, *tx_id, "insufficient fee balance");
    };

    let stored_art = if !*is_transfer {
        if state.deeds.contains_key(deed_id) {
            return reject(state, *deed_id, "deed already minted");
        }
        let expected = deed_issue_digest(
            chain,
            actor,
            recipient,
            collection,
            title,
            content_hash,
            *fee,
            salt,
        );
        if expected != *deed_id
            || *tx_id != *deed_id
            || collection.is_empty()
            || title.is_empty()
            || !verify_deed_sig_in(state, actor_pubkey, actor, deed_id, sig65)
        {
            return reject(state, *deed_id, "invalid deed mint");
        }
        StoredDeed {
            deed_id: *deed_id,
            issuer: *actor,
            owner: *recipient,
            collection: collection.clone(),
            title: title.clone(),
            content_hash: *content_hash,
        }
    } else {
        let Some(mut cur_art) = state.deeds.get(deed_id).cloned() else {
            return reject(state, *deed_id, "deed not found");
        };
        let expected = deed_transfer_digest(chain, deed_id, actor, recipient, *fee, salt);
        if cur_art.owner != *actor
            || expected != *tx_id
            || !verify_deed_sig_in(state, actor_pubkey, actor, tx_id, sig65)
        {
            return reject(state, *tx_id, "invalid deed transfer");
        }
        cur_art.owner = *recipient;
        cur_art
    };

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let message = format!(
        "1-of-1 bearer deed `{}` owned by {}",
        stored_art.title,
        recipient.short_hex()
    );
    Change::receipt(
        vec![WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: Some(stored_art),
            endorsement: None,
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *deed_id,
        Amount::ZERO,
        message,
    )
}
