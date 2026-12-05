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

//! UpsertScriptVault.

use xcr_types::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::StoredScriptVault;
use crate::state_leaves::script_vault_leaf_hash;

impl LedgerState {
    pub(super) fn apply_upsert_script_vault(
        &mut self,
        vault: StoredScriptVault,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        let vid = vault.vault_id;
        let now_unspent = !vault.spent;
        let new_locked = if now_unspent {
            vault.amount.bits() as u128
        } else {
            0
        };
        let new_h = (update_acc && now_unspent).then(|| script_vault_leaf_hash(&vault));
        let old = self.script_vaults.insert(vid, vault);
        let was_unspent = old.as_ref().is_some_and(|o| !o.spent);
        let old_locked = if was_unspent {
            old.as_ref().unwrap().amount.bits() as u128
        } else {
            0
        };
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if was_unspent && !now_unspent {
            self.open_script_vaults_count -= 1;
        } else if !was_unspent && now_unspent {
            self.open_script_vaults_count += 1;
        }
        if update_acc {
            let old_h = old
                .as_ref()
                .filter(|o| !o.spent)
                .map(script_vault_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.finalized_txs.insert(vid);
    }
}
