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

//! Ledger state for guardian key registrations (WAL tag 32).
//!
//! [`StoredGuardianKey`] is an account's registered vault guardian key. It is part of
//! the state root.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Hash, U32, U64};
use xcr_crypto::domain_hash;
use xcr_types::{Address, Hash32};

use super::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, WalRecord};

pub const TAG_UPSERT_GUARDIAN_KEY: u8 = 32;

/// An account's registered vault guardian key (`xcr_sdk::guardian_keys::GuardianRecord`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredGuardianKey {
    pub owner: Address,
    pub generation: u32,
    pub root: Hash32,
    pub active_from_unix: u64,
    pub previous_root: Hash32,
}


fn guardian_leaf_hash(g: &StoredGuardianKey) -> Hash32 {
    domain_hash(
        "XCR.STATE.GUARDIAN_KEY.V1",
        &[
            g.owner.as_bytes(),
            &g.generation.to_le_bytes(),
            g.root.as_bytes(),
            &g.active_from_unix.to_le_bytes(),
            g.previous_root.as_bytes(),
        ],
    )
}

struct_codec! {
    pub GuardianKey for StoredGuardianKey {
        owner: Addr, generation: U32, root: Hash, active_from_unix: U64, previous_root: Hash,
    }
}

impl LedgerState {
    pub fn apply_guardian(&mut self, record: WalRecord, update_acc: bool) {
        match record {
            WalRecord::UpsertGuardianKey { tx_id, key } => {
                let old = self.guardian_keys.insert(key.owner, key);
                if update_acc {
                    let old_leaf = old.as_ref().map(guardian_leaf_hash);
                    self.state_tree
                        .replace(old_leaf.as_ref(), Some(guardian_leaf_hash(&key)));
                }
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            _ => unreachable!("not a guardian record"),
        }
    }

    /// Adds the guardian key records to a full recomputation of the state root.
    pub fn add_guardian_leaves(&self, tree: &mut RadixMerkleSet) {
        for g in self.guardian_keys.values() {
            tree.insert(guardian_leaf_hash(g));
        }
    }

    /// Snapshot of guardian keys for compaction and catch-up sync. Registrations are
    /// anchored to the already-spent transaction `anchor`, like the other account settings.
    pub fn push_guardian_snapshot(&self, anchor: Option<Hash32>, out: &mut Vec<WalRecord>) {
        if let Some(anchor_tx) = anchor {
            for &key in self.guardian_keys.values() {
                out.push(WalRecord::UpsertGuardianKey {
                    tx_id: anchor_tx,
                    key,
                });
            }
        }
    }

    /// The registered guardian key of `owner`, if any.
    pub fn guardian_key(&self, owner: &Address) -> Option<&StoredGuardianKey> {
        self.guardian_keys.get(owner)
    }
}
