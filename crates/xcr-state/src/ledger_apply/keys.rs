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

//! SetKeyRecord, UpsertGuardianKey, UpsertTradeKey, and UpsertRestrictedKey.

use xcr_contracts::key_rotation::KeyRecord;
use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::{StoredOrder, StoredPoll};
use crate::state_leaves::{poll_leaf_hash, restricted_key_leaf_hash};
use crate::trade_keys::StoredTradeKey;
use crate::wal_record::WalRecord;

impl LedgerState {
    pub(super) fn apply_set_key_record(
        &mut self,
        tx_id: Option<Hash32>,
        address: Address,
        record: KeyRecord,
        fee_burned: Amount,
        pocket_updates: Vec<(Address, Amount)>,
        update_acc: bool,
    ) {
        self.apply_key_record_mem(address, record, update_acc);
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        if let Some(tx_id) = tx_id {
            self.insert_nullifier_mem(tx_id, update_acc);
            self.finalized_txs.insert(tx_id);
        }
    }

    pub(super) fn apply_upsert_guardian_key(&mut self, rec: WalRecord, update_acc: bool) {
        self.apply_guardian(rec, update_acc);
    }

    pub(super) fn apply_upsert_trade_key(
        &mut self,
        tx_id: Hash32,
        key: StoredTradeKey,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        self.apply_trade_key_mem(key, update_acc);
        self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_restricted_key(
        &mut self,
        tx_id: Hash32,
        proxy_bind: Option<(Address, PublicKey, u8, Hash32)>,
        poll: Option<StoredPoll>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some((owner, pk, role, bind_id)) = proxy_bind {
            let del = pk.to_address();
            // A bind without limits replaces whatever the key was: a trade-only key's
            // band goes with it (`trade_keys`).
            self.remove_trade_key_mem(&owner, &del, update_acc);
            if role == 0 {
                if let Some((old_pk, old_r, old_bind)) = self.role_proxies.remove(&(owner, del))
                    && update_acc
                    && old_r > 0
                {
                    self.state_tree.remove(&restricted_key_leaf_hash(
                        &owner, &del, &old_pk, old_r, &old_bind,
                    ));
                }
            } else {
                let old = self.role_proxies.insert((owner, del), (pk, role, bind_id));
                if update_acc {
                    let old_h = old.filter(|&(_, r, _)| r > 0).map(|(old_pk, r, b)| {
                        restricted_key_leaf_hash(&owner, &del, &old_pk, r, &b)
                    });
                    let new_h = restricted_key_leaf_hash(&owner, &del, &pk, role, &bind_id);
                    self.state_tree.replace(old_h.as_ref(), Some(new_h));
                }
            }
        }
        if let Some(prop) = poll {
            let new_h = update_acc.then(|| poll_leaf_hash(&prop));
            let old = self.polls.insert(prop.poll_id, prop);
            if update_acc {
                let old_h = old.as_ref().map(poll_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }
}
