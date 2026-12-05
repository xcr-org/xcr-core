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

//! UpsertGroupPledge.

use xcr_types::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredGroupPledge;
use crate::state_leaves::group_pledge_leaf_hash;

impl LedgerState {
    pub(super) fn apply_upsert_group_pledge(
        &mut self,
        tx_id: Hash32,
        group_pledge: StoredGroupPledge,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        let cid = group_pledge.group_pledge_id;
        let new_pledged_u128: u128 = if group_pledge.status == 0 {
            group_pledge
                .pledges
                .iter()
                .map(|(_, a)| a.bits() as u128)
                .sum()
        } else {
            0
        };
        let new_h =
            (update_acc && group_pledge.status == 0).then(|| group_pledge_leaf_hash(&group_pledge));
        let old = self.group_pledges.insert(cid, group_pledge);
        let old_pledged_u128: u128 = old
            .as_ref()
            .filter(|o| o.status == 0)
            .map_or(0, |o| o.pledges.iter().map(|(_, a)| a.bits() as u128).sum());
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_pledged_u128 + new_pledged_u128;
        if update_acc {
            let old_h = old
                .as_ref()
                .filter(|o| o.status == 0)
                .map(group_pledge_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }
}
