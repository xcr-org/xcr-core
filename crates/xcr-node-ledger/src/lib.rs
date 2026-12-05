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
//! The node's ledger: the requests a node applies to the ledger.
//!
//! Accounts, contracts, the exchange, pools, the shielded pool, cancellable sends,
//! guardians, vaults and legacy, and the Bitcoin genesis unlock. The rules of each
//! request live in `xcr-request-handlers`. This crate writes the records. It does not open a socket
//! to another node.

pub mod account_ops;
pub mod cancel_copilot;
pub mod cancellable_sends;
pub mod contracts;
pub mod btc_genesis_fetch;
pub mod exchange;
pub mod genesis_unlock;
pub mod family;
pub mod guardian;
pub mod legacy;
pub mod onboarding;
pub mod polls;
pub mod pools;
pub mod pq_pool;
pub mod vault;

use std::fs;
use std::io::Write;
use std::path::Path;

#[cfg(test)]
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::STEALTH_KEM_CT_BYTES;
use xcr_storage::PersistentLedger;

/// A stealth output announcement: `(ephemeral_pub, view_tag, kem_ciphertext)`.
pub type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// On-disk announcement record: `one_time_address (32) ‖ ephemeral_pub (32) ‖ view_tag (1) ‖
/// ML-KEM-768 ciphertext (1,088)`.
pub const STEALTH_RECORD_BYTES: usize = 65 + STEALTH_KEM_CT_BYTES;

/// Hybrid stealth announcements. Earlier builds wrote a shorter record to a different file.
pub const STEALTH_OUTPUTS_FILE: &str = "stealth_outputs_v2.bin";

/// Appends one announcement to the node's stealth file and syncs it.
pub fn append_stealth_announcement(
    data_dir: &Path,
    one_time_address: &xcr_types::Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) {
    if kem_ciphertext.len() != STEALTH_KEM_CT_BYTES {
        return;
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let mut buf = Vec::with_capacity(STEALTH_RECORD_BYTES);
        buf.extend_from_slice(one_time_address.as_bytes());
        buf.extend_from_slice(ephemeral_pub);
        buf.push(view_tag);
        buf.extend_from_slice(kem_ciphertext);
        let _ = f.write_all(&buf);
        let _ = f.sync_data();
    }
}

/// How a fee is split when it is charged: one rule for every handler, kept with the sealed
/// operations (`xcr_request_handlers::charge_split`).
pub use xcr_request_handlers::charge_split;

/// Counts a fee that a ledger record has just charged, split by [`charge_split`]. The record
/// burned the fee's burned share (its `fee_burned`, zero where the seal takes the burn); the
/// rest waits here until the epoch's seal settles it (`xcr_net_operator::seal::seal_outcome`). Every
/// fee a handler charges goes through here, so the seal settles exactly what the fees left
/// unburned and supply is conserved to the bit.
pub fn add_unsettled_fee(unsettled_fee_bits: &mut i64, split: &xcr_types::FeeSplit) {
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(split.unburned().bits() as i64);
}

/// Everything a node accounts for: the money in the ledger (Pockets, stealth outputs, money
/// locked in contracts, archived Pockets), every burned bit and the fees waiting for the seal.
/// An operation moves money among these and never changes their sum: a fee leaves a Pocket and
/// becomes part burned, part unsettled, to the bit.
fn conserved_bits(ledger: &PersistentLedger, unsettled_fee_bits: i64) -> u128 {
    ledger.total_live_accounted_bits()
        + ledger.total_burned.bits() as u128
        + unsettled_fee_bits.max(0) as u128
}

/// Runs the contract operation `op`, and makes sure the fees it charged are counted only if
/// it wrote something: a handler counts its fee before it appends its first record, so an
/// operation the ledger refused whole (a dry run's stop, a Pocket over its daily limit, a
/// spender its seal did not reserve) has its fee taken back here. In debug builds (every test)
/// it then checks that the operation conserved [`conserved_bits`] to the bit, so every
/// fee-charging operation every test runs is a conservation test.
pub fn conserving<T>(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    op: impl FnOnce(&mut PersistentLedger, &mut i64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let fees_before = *unsettled_fee_bits;
    let records_before = ledger.record_count();
    let before = conserved_bits(ledger, fees_before);
    let out = op(ledger, unsettled_fee_bits);
    if out.is_err() && ledger.record_count() == records_before {
        *unsettled_fee_bits = fees_before;
    }
    debug_assert_eq!(
        conserved_bits(ledger, *unsettled_fee_bits),
        before,
        "an operation created or destroyed money"
    );
    out
}

/// The local devnet's genesis rules, which unit tests run contract handlers under.
#[cfg(test)]
pub(crate) fn test_genesis_rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(xcr_types::EpochId(0))
}

/// The network unit tests sign for: the local devnet's.
#[cfg(test)]
pub(crate) fn test_chain() -> xcr_types::ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}
