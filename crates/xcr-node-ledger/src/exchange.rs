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

//! Exchange and identity contracts: the order book, converting payments and fees paid in
//! tokens, `@name.xcr` handles, payment lanes and bundles, and deeds and endorsements.
//!
//! The operations themselves are sealed rules in `xcr-request-handlers` (`orders`, `token_payments`,
//! `handles`, `lanes`, `bundles`, `deeds`, `endorsements`). Advisory polls and deposit filters
//! are [`crate::polls`]. Freeing the handles of abandoned wallets at a seal stays here
//! ([`release_abandoned_handles_at_epoch`]).

use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::Amount;

mod handles;

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use xcr_contracts::{
    bundles::BundleOp, onchain_names::registration_fee_for_handle, order_book::LimitOrder,
};
#[cfg(test)]
use xcr_types::{Address, Hash32, MIN_BASE_FEE_BITS};

pub use handles::{HANDLE_SWEEP_EVERY_EPOCHS, release_abandoned_handles_at_epoch};

/// [`execute_exchange_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_exchange_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_exchange_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_exchange_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an exchange or identity request at `now_unix`. Polls go to [`crate::polls`], pools and
/// onboarding go on from there, and any other sealed request is applied here before the pool.
pub fn execute_exchange_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if crate::polls::is_polls_request(req) {
        return crate::polls::execute_polls_rpc_at(
            chain, req, ledger, unsettled_fee_bits, rules, now_unix,
        );
    }
    if crate::pools::is_pools_request(req) || crate::onboarding::is_onboarding_request(req) {
        return crate::pools::execute_pools_rpc_at(
            chain, req, ledger, unsettled_fee_bits, rules, now_unix,
        );
    }
    if let Some(outcome) = xcr_request_handlers::execute(
        chain,
        req,
        ledger,
        &xcr_request_handlers::Ctx::new(rules, now_unix),
    ) {
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    crate::pools::execute_pools_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

#[cfg(test)]
mod handle_expiry_tests;
#[cfg(test)]
mod tests;
