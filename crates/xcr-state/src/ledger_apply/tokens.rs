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

//! UpsertToken and the asset-supply update of UpsertHeldGiftOrBurn.

use xcr_types::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredToken;
use crate::state_leaves::{asset_bal_leaf_hash, token_leaf_hash};

impl LedgerState {
    pub(super) fn apply_upsert_token(
        &mut self,
        tx_id: Hash32,
        asset: Option<StoredToken>,
        balance_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some(a) = asset {
            let new_h = update_acc.then(|| token_leaf_hash(&a));
            let old = self.tokens.insert(a.asset_id, a);
            if update_acc {
                let old_h = old.as_ref().map(token_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        for (owner, aid, new_units) in balance_updates {
            let old_units = self.asset_balances.insert((owner, aid), new_units);
            if update_acc {
                let old_h = old_units
                    .filter(|&u| u > 0)
                    .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                let new_h = (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }

    pub(super) fn apply_asset_supply_update(
        &mut self,
        asset_supply_update: Option<(Hash32, u64)>,
        update_acc: bool,
    ) {
        if let Some((aid, new_sup)) = asset_supply_update
            && let Some(na) = self.tokens.get_mut(&aid)
        {
            let old_h = update_acc.then(|| token_leaf_hash(na));
            na.total_supply = new_sup;
            if update_acc {
                let new_h = token_leaf_hash(na);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
    }
}
