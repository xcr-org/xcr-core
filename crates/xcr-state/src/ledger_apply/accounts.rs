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

//! UpsertPocket, PublishKeyBundle, KeepStealthRemainder, ClaimStealthUtxo, and auto-onboard pockets.

use std::collections::btree_map::Entry;

use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_types::{Address, Amount, Hash32, PocketState};

use crate::ledger_state::LedgerState;
use crate::records::StoredPocket;
use crate::state_leaves::{pocket_leaf_hash, utxo_leaf_hash};

impl LedgerState {
    /// Takes `address` out of hot `pockets`, keeping the totals and (with `update_acc`) the
    /// state tree in step. Only archiving removes a pocket ([`Self::archive_pockets`]).
    pub fn remove_pocket_mem(
        &mut self,
        address: &Address,
        update_acc: bool,
    ) -> Option<StoredPocket> {
        let old = self.pockets.remove(address)?;
        self.pockets_total_bits -= old.state.balance.bits() as u128;
        if update_acc {
            self.state_tree
                .remove(&pocket_leaf_hash(address, &old.state));
        }
        Some(old)
    }

    /// The only place a pocket enters hot state. An address with archived pockets awaiting
    /// revival never gets a pocket below its archived nonce floor here, whoever creates it and
    /// for whatever reason (a payment in, a reward, a registration): starting it at `0` would
    /// let every payment its owner signed before the archive be replayed (`archival`).
    pub fn upsert_pocket_mem(
        &mut self,
        address: Address,
        mut stored: StoredPocket,
        update_acc: bool,
    ) {
        if let Some(stub) = self.archived_stubs.get(&address)
            && stored.state.nonce < stub.nonce_floor
        {
            stored.state.nonce = stub.nonce_floor;
        }
        // An address with a key record answers to the record's key, whatever wrote its Pocket:
        // a Pocket created again by a reward, a claim or a revival never comes back under the
        // address's first key (`key_records`).
        if let Some(record) = self.key_records.get(&address) {
            stored.public_key = record.active_pubkey;
            stored.state.aux_commitment =
                xcr_contracts::key_rotation::key_record_commitment(&address, Some(record));
        }
        let new_bal = stored.state.balance;
        let new_h = update_acc.then(|| pocket_leaf_hash(&address, &stored.state));
        let old = self.pockets.insert(address, stored);
        if let Some(ref old) = old {
            self.pockets_total_bits = self.pockets_total_bits - (old.state.balance.bits() as u128)
                + (new_bal.bits() as u128);
        } else {
            self.pockets_total_bits += new_bal.bits() as u128;
        }
        if let Some(new_h) = new_h {
            let old_h = old.as_ref().map(|o| pocket_leaf_hash(&address, &o.state));
            self.state_tree.replace(old_h.as_ref(), Some(new_h));
        }
    }

    pub fn add_stealth_utxo_mem(&mut self, addr: Address, delta: Amount, update_acc: bool) {
        if delta.is_zero() {
            return;
        }
        match self.stealth_utxos.entry(addr) {
            Entry::Occupied(mut occ) => {
                let old_amt = *occ.get();
                let new_amt = old_amt.saturating_add(delta);
                *occ.get_mut() = new_amt;
                self.stealth_utxos_total_bits = self.stealth_utxos_total_bits
                    - (old_amt.bits() as u128)
                    + (new_amt.bits() as u128);
                if update_acc {
                    let old_h = (!old_amt.is_zero()).then(|| utxo_leaf_hash(&addr, old_amt));
                    let new_h = (!new_amt.is_zero()).then(|| utxo_leaf_hash(&addr, new_amt));
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(delta);
                self.stealth_utxos_total_bits += delta.bits() as u128;
                if update_acc {
                    self.state_tree.insert(utxo_leaf_hash(&addr, delta));
                }
            }
        }
    }

    pub fn remove_stealth_utxo_mem(&mut self, addr: &Address, update_acc: bool) {
        if let Some(old_amt) = self.stealth_utxos.remove(addr) {
            self.stealth_utxos_total_bits -= old_amt.bits() as u128;
            if update_acc && !old_amt.is_zero() {
                self.state_tree.remove(&utxo_leaf_hash(addr, old_amt));
            }
        }
    }

    pub(super) fn apply_upsert_pocket(
        &mut self,
        address: Address,
        public_key: PublicKey,
        state: PocketState,
        update_acc: bool,
    ) {
        self.upsert_pocket_mem(address, StoredPocket { public_key, state }, update_acc);
    }

    pub(super) fn apply_publish_key_bundle(&mut self, address: Address, bundle: HybridKeyBundle) {
        if self.key_bundle_fits(&address, &bundle) {
            self.key_bundles.entry(address).or_insert(bundle);
        }
    }

    pub(super) fn apply_keep_stealth_remainder(
        &mut self,
        one_time_address: Address,
        amount: Amount,
        update_acc: bool,
    ) {
        self.add_stealth_utxo_mem(one_time_address, amount, update_acc);
    }

    pub(super) fn apply_claim_stealth_utxo(
        &mut self,
        tx_id: Hash32,
        one_time_address: Address,
        claimant_pocket: Address,
        new_pocket_balance: Amount,
        fee_burned: Amount,
        claim_nullifier: Hash32,
        update_acc: bool,
    ) {
        self.remove_stealth_utxo_mem(&one_time_address, update_acc);
        if let Some(sp) = self.pockets.get_mut(&claimant_pocket) {
            let old_bal = sp.state.balance;
            let old_h = pocket_leaf_hash(&claimant_pocket, &sp.state);
            sp.state.balance = new_pocket_balance;
            self.pockets_total_bits = self.pockets_total_bits - (old_bal.bits() as u128)
                + (new_pocket_balance.bits() as u128);
            if update_acc {
                let new_h = pocket_leaf_hash(&claimant_pocket, &sp.state);
                self.state_tree.replace(Some(&old_h), Some(new_h));
            }
        }
        self.circulating_supply = self
            .circulating_supply
            .checked_sub(fee_burned)
            .unwrap_or(Amount::ZERO);
        self.total_burned = self.total_burned.saturating_add(fee_burned);
        self.insert_nullifier_mem(claim_nullifier, update_acc);
        // A claim runs only at a seal, so it shows its claimant alive at the seal's epoch.
        if let Some(clock) = self.seal_clock {
            self.touch_legacy_activity_mem(&claimant_pocket, clock.epoch.0, update_acc);
        }
        self.finalized_txs.insert(tx_id);
    }

    pub(super) fn apply_auto_onboard_pocket(
        &mut self,
        auto_onboard_pocket: Option<(Address, PublicKey, PocketState)>,
        update_acc: bool,
    ) {
        if let Some((addr, public_key, state)) = auto_onboard_pocket {
            self.upsert_pocket_mem(addr, StoredPocket { public_key, state }, update_acc);
        }
    }
}
