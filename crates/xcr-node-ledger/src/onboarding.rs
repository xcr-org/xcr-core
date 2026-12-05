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

//! Free daily transfers, held payments, drops, burn receipts and restricted keys.
//!
//! The rules are `xcr_request_handlers::free_transfers`, `held_payments`, `drops`, `burns` and
//! `restricted_keys`. Expired held payments are returned to their senders at each seal
//! ([`refund_expired_held_payments`]).

use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::PersistentLedger;

/// [`execute_onboarding_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_onboarding_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_onboarding_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_onboarding_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an onboarding request at `now_unix`, or hands anything else to the quantum-safe pool.
pub fn execute_onboarding_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if is_onboarding_request(req)
        && let Some(outcome) =
            xcr_request_handlers::execute(chain, req, ledger, &xcr_request_handlers::Ctx::new(rules, now_unix))
    {
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    Ok(
        crate::pq_pool::execute_pq_pool_rpc(chain, req, ledger, unsettled_fee_bits, rules)?
            .unwrap_or((
                NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
                false,
            )),
    )
}

/// Whether `req` is a free transfer, held payment, drop, burn receipt or restricted key.
pub(crate) fn is_onboarding_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::FreeDailyTransfer { .. }
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
    )
}

/// Returns every held payment that has expired unclaimed by `time_unix` to its sender
/// (`xcr_request_handlers::held_payments::refund_expired`), and returns how many it refunded.
pub fn refund_expired_held_payments(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let records = xcr_request_handlers::held_payments::refund_expired(chain, ledger, time_unix);
    let refunded = records.len();
    for record in records {
        ledger.append_nosync(record)?;
    }
    if refunded > 0 {
        ledger.flush_wal()?;
    }
    Ok(refunded)
}
