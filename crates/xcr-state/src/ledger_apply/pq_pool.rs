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

//! SetPqPoolFastState, RecordSpentNullifiers, and UpsertPqPool.

use xcr_types::{Address, Amount, EpochId, Hash32};

use crate::ledger_state::LedgerState;
use crate::state_leaves::{
    pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_note_leaf_hash, pq_root_leaf_hash,
};

impl LedgerState {
    pub(super) fn apply_set_pq_pool_fast_state(
        &mut self,
        anchors: Vec<Hash32>,
        frozen: Vec<(Hash32, EpochId, Hash32)>,
        update_acc: bool,
    ) {
        let next = crate::PqPoolFastState { anchors, frozen };
        if update_acc && self.pq_pool_fast != next {
            let old_h = (!self.pq_pool_fast.is_empty()).then(|| self.pq_pool_fast.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_fast = next;
    }

    pub(super) fn apply_record_spent_nullifiers(
        &mut self,
        nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_pq_pool(
        &mut self,
        tx_id: Hash32,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if !frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
            self.pq_pool_frontier = frontier;
        }
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }
        for n in notes {
            let idx = self.pq_pool_notes.len() as u64;
            if update_acc {
                self.state_tree.insert(pq_note_leaf_hash(idx, &n));
            }
            self.pq_pool_notes.push(n);
        }
        for r in roots {
            if self.pq_pool_roots.insert(r) && update_acc {
                self.state_tree.insert(pq_root_leaf_hash(&r));
            }
        }
        if self.pq_pool_balance != new_pool_balance {
            let old_pool = self.pq_pool_balance;
            self.locked_contracts_total_bits = self.locked_contracts_total_bits
                - (old_pool.bits() as u128)
                + (new_pool_balance.bits() as u128);
            self.pq_pool_balance = new_pool_balance;
            if update_acc {
                let old_h = (!old_pool.is_zero()).then(|| pq_bal_leaf_hash(old_pool));
                let new_h =
                    (!new_pool_balance.is_zero()).then(|| pq_bal_leaf_hash(new_pool_balance));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }
}
