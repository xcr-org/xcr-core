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

//! Bundles of operations that apply together or not at all.

use xcr_contracts::bundles::{
    BundleOp,
    bundle_digest,
    decode_bundle_ops,
    verify_bundle_sig_in,
};
use xcr_contracts::order_book::LimitOrder;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_net_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::StagedLedger;
use crate::{Change, Ctx, Outcome, already_done, charge_split, reject};

/// `ExecuteBundle`: runs a signed list of transfers and trades on a scratch view of the ledger
/// and writes their combined effect as one `UpsertLaneOrBundle` record, or nothing if any op
/// fails or the sender's net XCR debit exceeds `max_xcr_debit`.
pub fn bundle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender,
        sender_pubkey,
        ops_bytes,
        max_xcr_debit,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(batch_id) {
        return already_done(state, *batch_id, Amount::ZERO, "Bundle already finalized");
    }
    let Some(ops) = decode_bundle_ops(ops_bytes) else {
        return reject(state, *batch_id, "malformed Bundle ops");
    };
    let expected = bundle_digest(chain, sender, ops_bytes, *max_xcr_debit, *fee, salt);
    if expected != *batch_id
        || *fee < ctx.min_fee
        || !verify_bundle_sig_in(state, sender_pubkey, sender, batch_id, sig65)
    {
        return reject(state, *batch_id, "invalid Bundle signature");
    }

    let mut stage = StagedLedger::new(state);
    let Some(initial_bal) = stage.pocket_bal(sender) else {
        return reject(state, *batch_id, "sender Pocket not found");
    };
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *batch_id, e);
    }

    for op in &ops {
        match op {
            BundleOp::TransferXcr { to, amount } => {
                if amount.is_zero() || !stage.pocket_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferXcr op");
                }
                if let Err(e) = state.check_deposit_filter_allowed(sender, to, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.debit_xcr(sender, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(to, *amount) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOp::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                if *units == 0 || !stage.pocket_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferAsset op");
                }
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                stage.credit_asset(to, asset_id, *units);
            }
            BundleOp::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                let Some(budget) = LimitOrder::checked_quote_bits(*units, *max_price_bits) else {
                    return reject(state, *batch_id, "reverted: quote overflow");
                };
                if let Err(e) = stage.debit_xcr(sender, Amount::from_bits(budget)) {
                    return reject(state, *batch_id, e);
                }
                let (bought, spent) =
                    match stage.buy_from_asks(asset_id, *units, *max_price_bits, budget) {
                        Ok(v) => v,
                        Err(e) => return reject(state, *batch_id, e),
                    };
                if bought < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient ask liquidity for exact bundle buy",
                    );
                }
                stage.credit_asset(sender, asset_id, bought);
                let _ = stage.credit_xcr(sender, Amount::from_bits(budget - spent));
            }
            BundleOp::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                let (sold, proceeds) = match stage.sell_into_bids(asset_id, *units, *min_price_bits)
                {
                    Ok(v) => v,
                    Err(e) => return reject(state, *batch_id, e),
                };
                if sold < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient bid liquidity for exact bundle sell",
                    );
                }
                let _ = stage.credit_xcr(sender, Amount::from_bits(proceeds));
            }
        }
    }

    let final_bal = stage.pocket_bal(sender).unwrap_or(Amount::ZERO);
    let net_debit = initial_bal.checked_sub(final_bal).unwrap_or(Amount::ZERO);
    if net_debit > *max_xcr_debit {
        return reject(
            state,
            *batch_id,
            "reverted by Post-Condition Guard: net XCR debit exceeded max_xcr_debit",
        );
    }

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let op_len = ops.len();
    let (order_updates, asset_updates, pocket_updates) = stage.into_deltas();
    Change::receipt(
        vec![WalRecord::UpsertLaneOrBundle {
            tx_id: *batch_id,
            lane_update: None,
            order_updates,
            asset_updates,
            pocket_updates,
            fee_burned: fs.burned,
        }],
        Some(fs),
        *batch_id,
        net_debit,
        format!(
            "composable Bundle settled all {op_len} ops atomically (net debit {})",
            net_debit.format_symbolic()
        ),
    )
}
