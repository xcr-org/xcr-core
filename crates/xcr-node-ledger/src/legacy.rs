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

//! Protocol-native multi-recipient heartbeat legacy splits.
//!
//! Paying an estate out, and the heirs' claim windows, live in [`estate_cascade`] and
//! [`legacy_distribution`]. A key change runs here too: it is a sign of life on the
//! owner's plan.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_crypto::{STEALTH_KEM_CT_BYTES, domain_hash};
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, StoredHeldPayment, WalRecord};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LegacyAllocation, VaultState, split_bits_by_bps,
};

use crate::{StealthAnnouncement, append_stealth_announcement};

#[cfg(test)]
use xcr_contracts::vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest, vault_queue_withdrawal_digest,
};
#[cfg(test)]
use xcr_contracts::legacy::{
    legacy_cancel_claim_digest, legacy_set_policy_digest, legacy_status_query_digest,
};
#[cfg(test)]
use xcr_crypto::PublicKey;
#[cfg(test)]
use xcr_net_link::{
    FinalizedLegacyEntryWire, LegacyCancelClaimWire, LegacySetPolicyWire, LegacyStatusQueryWire,
    MAX_FINALIZED_LEGACY_PAGE, VaultCancelWire, VaultDepositWire, VaultQueueWire,
};
#[cfg(test)]
use xcr_request_handlers::legacy_policy::{
    finalized_legacies as handle_get_finalized_legacies, finalized_legacy_page,
    own_status as handle_get_own_legacy_status,
};
#[cfg(test)]
use xcr_storage::StoredLegacyState;

fn receipt(
    ledger: &PersistentLedger,
    accepted: bool,
    id: Hash32,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: ledger.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// A read of finalized estates or of the owner's own plan.
pub fn is_legacy_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetFinalizedLegacies { .. } | NodeRpcRequest::GetOwnLegacyStatus(_)
    )
}

/// `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// Runs an inheritance-plan request, or a key change, at `(active_epoch, now_unix)`.
///
/// A Safety Vault request is also accepted here: the sealed rules for both live in
/// `xcr_request_handlers::legacy_policy::execute_at_epoch`. Returns `None` for anything else.
#[allow(clippy::too_many_arguments)]
pub fn execute_legacy_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let ctx = xcr_request_handlers::Ctx::new(rules, now_unix);
        let Some(outcome) = xcr_request_handlers::legacy_policy::execute_at_epoch(
            chain, req, ledger, &ctx, active_epoch,
        )
        .or_else(|| {
            xcr_request_handlers::key_rotation::execute_at_epoch(
                chain, req, ledger, &ctx, active_epoch,
            )
        }) else {
            return Ok(None);
        };
        let (resp, mutated) = crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)?;
        Ok(Some((resp, mutated, Vec::new())))
    })
}

mod estate_cascade;
mod legacy_distribution;

use estate_cascade::open_estate_escrow;
pub use estate_cascade::{close_due_estate_windows, heir_escrow_claim_id, pay_estate};
pub use legacy_distribution::*;

#[cfg(test)]
mod estate_cascade_tests;
#[cfg(test)]
mod stateless_guardian_tests;
#[cfg(test)]
mod tests;
