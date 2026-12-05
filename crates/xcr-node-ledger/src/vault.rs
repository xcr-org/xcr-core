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

//! On-chain Safety Vaults (`VaultState` + WOTS+ guardian cancel).
//!
//! The Bitcoin header fetch this vault's genesis proof uses lives in
//! [`crate::btc_genesis_fetch`].

use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::PersistentLedger;
use xcr_types::{Address, EpochId};

use crate::StealthAnnouncement;

#[cfg(test)]
use xcr_contracts::vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest, vault_queue_withdrawal_digest,
};
#[cfg(test)]
use xcr_net_link::{
    VaultCancelWire, VaultDepositWire, VaultQueueWire,
};

pub use crate::btc_genesis_fetch::*;
pub use xcr_request_handlers::vault::{
    MAX_VAULT_TIMELOCK_MS, MIN_LOCAL_VAULT_TIMELOCK_MS, MIN_PUBLIC_VAULT_TIMELOCK_MS,
    active_guardian_root_at,
};

/// `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// A read of an account's Safety Vault.
pub fn is_vault_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(req, NodeRpcRequest::GetVaultState { .. })
}

fn is_vault_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultQueueWithdrawal(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::GetVaultState { .. }
    )
}

/// Runs a Safety Vault request at `(active_epoch, now_unix)`.
///
/// Returns `(response, newly_mutated, new_stealth_announcements)`, or `None` when `req`
/// is not a vault request.
#[allow(clippy::too_many_arguments)]
pub fn execute_vault_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    if !is_vault_request(req) {
        return Ok(None);
    }
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let ctx = xcr_request_handlers::Ctx::new(rules, now_unix);
        let Some(outcome) = xcr_request_handlers::legacy_policy::execute_at_epoch(
            chain, req, ledger, &ctx, active_epoch,
        ) else {
            return Ok(None);
        };
        let (resp, mutated) = crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)?;
        Ok(Some((resp, mutated, Vec::new())))
    })
}

/// Releases any queued Safety Vault withdrawals whose cooling window has elapsed
/// (`xcr_request_handlers::vault::settle_matured`), and returns how many it paid into a Pocket.
pub fn settle_matured_vault_withdrawals(
    ledger: &mut PersistentLedger,
    now_ms: u64,
) -> io::Result<usize> {
    let (records, released) = xcr_request_handlers::vault::settle_matured(ledger, now_ms);
    for record in records {
        ledger.append_nosync(record)?;
    }
    Ok(released)
}

#[cfg(test)]
mod tests;
