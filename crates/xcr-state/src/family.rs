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

//! Ledger state for Family Pockets (WAL tags 33-34).
//!
//! - [`StoredLimitedKeyLimits`] (tag 33): an owner's change to a limited key's cap and end
//!   date. Part of the state root, since spends are checked against it.
//! - [`StoredLimitedKeySpend`] (tag 34): a note of one limited-key payment, so the key's
//!   owner (a parent, for a Family Pocket) can see what it was spent on. An index each node
//!   keeps for queries: it is **not** part of the state root, and each node stamps the time
//!   it saw the payment. At most [`MAX_SPENDS_KEPT_PER_KEY`] per key are kept.

use std::collections::VecDeque;

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Hash, U32, U64};
use xcr_crypto::domain_hash;
use xcr_types::{Address, Amount, Hash32};

use super::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, WalRecord};

pub const TAG_UPSERT_LIMITED_KEY_LIMITS: u8 = 33;
pub const TAG_LIMITED_KEY_SPEND_NOTE: u8 = 34;

/// Most payment notes kept per limited key; older ones are dropped.
pub const MAX_SPENDS_KEPT_PER_KEY: usize = 32;

/// The owner's latest change to a limited key's cap and end date. Replaces the grant's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredLimitedKeyLimits {
    pub session_id: Hash32,
    pub max_spend: Amount,
    pub expiry_unix: u64,
    pub version: u32,
}

/// One payment made with a limited key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredLimitedKeySpend {
    pub session_id: Hash32,
    pub spend_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub unix: u64,
}

fn limits_leaf_hash(l: &StoredLimitedKeyLimits) -> Hash32 {
    domain_hash(
        "XCR.STATE.LIMITED_KEY_LIMITS.V1",
        &[
            l.session_id.as_bytes(),
            &l.max_spend.bits().to_le_bytes(),
            &l.expiry_unix.to_le_bytes(),
            &l.version.to_le_bytes(),
        ],
    )
}

struct_codec! {
    pub KeyLimits for StoredLimitedKeyLimits {
        session_id: Hash, max_spend: Amt, expiry_unix: U64, version: U32,
    }
}

struct_codec! {
    pub KeySpend for StoredLimitedKeySpend {
        session_id: Hash, spend_id: Hash, recipient: Addr, amount: Amt, fee: Amt, unix: U64,
    }
}

impl LedgerState {
    pub fn apply_family(&mut self, record: WalRecord, update_acc: bool) {
        match record {
            WalRecord::UpsertLimitedKeyLimits { tx_id, limits } => {
                let old = self.limited_key_limits.insert(limits.session_id, limits);
                if update_acc {
                    let old_leaf = old.as_ref().map(limits_leaf_hash);
                    self.state_tree
                        .replace(old_leaf.as_ref(), Some(limits_leaf_hash(&limits)));
                }
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::LimitedKeySpendNote(s) => {
                let notes = self.limited_key_spends.entry(s.session_id).or_default();
                if notes.iter().any(|n| n.spend_id == s.spend_id) {
                    return;
                }
                notes.push_front(s);
                notes.truncate(MAX_SPENDS_KEPT_PER_KEY);
            }
            _ => unreachable!("not a family record"),
        }
    }

    /// Adds the limited-key cap records to a full recomputation of the state root.
    pub fn add_family_leaves(&self, tree: &mut RadixMerkleSet) {
        for l in self.limited_key_limits.values() {
            tree.insert(limits_leaf_hash(l));
        }
    }

    /// Snapshot of limited-key caps and spend notes. Caps are anchored to `anchor`.
    /// Spend notes are oldest first, so replaying them rebuilds the same newest-first list.
    pub fn push_family_snapshot(&self, anchor: Option<Hash32>, out: &mut Vec<WalRecord>) {
        if let Some(anchor_tx) = anchor {
            for &limits in self.limited_key_limits.values() {
                out.push(WalRecord::UpsertLimitedKeyLimits {
                    tx_id: anchor_tx,
                    limits,
                });
            }
        }
        for notes in self.limited_key_spends.values() {
            out.extend(
                notes
                    .iter()
                    .rev()
                    .map(|&n| WalRecord::LimitedKeySpendNote(n)),
            );
        }
    }

    /// A limited key's latest payments, newest first.
    pub fn limited_key_recent_spends(
        &self,
        session_id: &Hash32,
    ) -> Option<&VecDeque<StoredLimitedKeySpend>> {
        self.limited_key_spends.get(session_id)
    }
}
