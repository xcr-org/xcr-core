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
//! Moving a payment lane forward without paying anyone.

use xcr_contracts::lanes::{check_lane_advance, lane_advance_digest, verify_lane_sig_in};
use xcr_net_protocol::rpc::NodeRpcRequest;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain};

use crate::staged_ledger::StagedLedger;
use crate::{Change, Ctx, Outcome, already_done, charge_split, reject};

/// `LaneAdvance`: the owner moves a lane forward without paying anyone, so every payment
/// already signed on the lane with a lower sequence number can never be made. One record lowers
/// the owner's Pocket by the fee, stores the lane's new number and spends the operation's id.
pub fn lane_advance(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::LaneAdvance {
        tx_id,
        sender,
        sender_pubkey,
        lane_id,
        new_seq,
        fee,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return already_done(
            state,
            *tx_id,
            Amount::ZERO,
            "this payment lane was already moved forward by this request",
        );
    }
    if lane_advance_digest(chain, sender, *lane_id, *new_seq, *fee) != *tx_id
        || !verify_lane_sig_in(state, sender_pubkey, sender, tx_id, sig65)
    {
        return reject(state, *tx_id, "invalid lane advance signature");
    }
    if *fee < ctx.min_fee {
        return reject(state, *tx_id, "the fee is below the network minimum");
    }
    let current_seq = state
        .lane_nonces
        .get(&(*sender, *lane_id))
        .copied()
        .unwrap_or(0);
    if let Err(e) = check_lane_advance(*lane_id, current_seq, *new_seq) {
        return reject(state, *tx_id, &e.to_string());
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *tx_id, e);
    }
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertLaneOrBundle {
            tx_id: *tx_id,
            lane_update: Some((*sender, *lane_id, *new_seq)),
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        Amount::ZERO,
        format!(
            "payment lane #{lane_id} moved forward from {current_seq} to {new_seq}: every \
             payment signed on it below {new_seq} is cancelled"
        ),
    )
}
