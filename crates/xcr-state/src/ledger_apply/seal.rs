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

//! OpenSeal, RecordSealCompute, RestoreReleaseHandover, RecordFastFinality, RecordEpochSettlement, and SetSignalTally.

use xcr_types::{Address, Amount, EpochId, Hash32};

use crate::ledger_state::LedgerState;
use crate::release_handover::HandoverSummary;
use crate::state_leaves::pocket_leaf_hash;

impl LedgerState {
    pub(super) fn apply_open_seal(&mut self, epoch: EpochId, time_unix: u64) {
        self.seal_clock = Some(crate::pocket_spending::SealClock::at(epoch, time_unix));
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_record_seal_compute(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        authors: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_seal_compute_mem(epoch.0, settled_fees.bits(), &authors, update_acc);
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_restore_release_handover(
        &mut self,
        summary: HandoverSummary,
        day_compute: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_restore_release_handover_mem(summary, &day_compute, update_acc);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_record_fast_finality(
        &mut self,
        tx_id: Hash32,
        sender: Address,
        new_nonce: u64,
        new_balance: Amount,
        new_daily_spent: Amount,
        day_index: u64,
        recipient_stealth: Address,
        stealth_amount: Amount,
        fee_burned: Amount,
        nullifier: Option<Hash32>,
        epoch: EpochId,
        update_acc: bool,
    ) {
        if let Some(sp) = self.pockets.get_mut(&sender) {
            let old_bal = sp.state.balance;
            let old_h = pocket_leaf_hash(&sender, &sp.state);
            sp.state.nonce = new_nonce;
            sp.state.balance = new_balance;
            sp.state.daily_spent = new_daily_spent;
            sp.state.current_day = day_index;
            self.pockets_total_bits =
                self.pockets_total_bits - (old_bal.bits() as u128) + (new_balance.bits() as u128);
            if update_acc {
                let new_h = pocket_leaf_hash(&sender, &sp.state);
                self.state_tree.replace(Some(&old_h), Some(new_h));
            }
        }
        if !stealth_amount.is_zero() {
            self.add_stealth_utxo_mem(recipient_stealth, stealth_amount, update_acc);
        }
        self.circulating_supply = self
            .circulating_supply
            .checked_sub(fee_burned)
            .unwrap_or(Amount::ZERO);
        self.total_burned = self.total_burned.saturating_add(fee_burned);
        if let Some(n) = nullifier {
            self.insert_nullifier_mem(n, update_acc);
        }
        if sender != Address::from_bytes([0u8; 32]) {
            // The epoch the payment was certified in, never the epoch this node has
            // reached: nodes apply a payment at different moments.
            self.touch_legacy_activity_mem(&sender, epoch.0, update_acc);
        }
        self.finalized_txs.insert(tx_id);
    }

    pub(super) fn apply_record_epoch_settlement(
        &mut self,
        epoch: EpochId,
        minted_emission: Amount,
        burned_fees: Amount,
        payouts: Vec<(Address, Amount)>,
    ) {
        self.latest_epoch = epoch;
        self.circulating_supply = self
            .circulating_supply
            .saturating_add(minted_emission)
            .checked_sub(burned_fees)
            .unwrap_or(Amount::ZERO);
        self.total_burned = self.total_burned.saturating_add(burned_fees);
        for (addr, amt) in payouts {
            let entry = self.miner_balances.entry(addr).or_default();
            *entry = entry.saturating_add(amt);
        }
    }

    pub(super) fn apply_set_signal_tally(
        &mut self,
        last_epoch: Option<EpochId>,
        rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
        update_acc: bool,
    ) {
        let next = crate::SignalTallyState { last_epoch, rows };
        if update_acc && self.signal_tally != next {
            let old_h = (!self.signal_tally.is_empty()).then(|| self.signal_tally.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.signal_tally = next;
    }
}
