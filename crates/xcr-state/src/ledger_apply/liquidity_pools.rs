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

//! UpsertLiquidityPool.

use xcr_types::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::{StoredLiquidityPool, StoredOrder};
use crate::state_leaves::{amm_lp_leaf_hash, amm_pool_leaf_hash};

impl LedgerState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_liquidity_pool(
        &mut self,
        tx_id: Hash32,
        pool: Option<StoredLiquidityPool>,
        lp_updates: Vec<(Address, Hash32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some(p) = pool {
            let new_active =
                p.total_lp_shares > 0 || !p.reserve_xcr.is_zero() || p.reserve_asset > 0;
            let new_locked = p.reserve_xcr.bits() as u128;
            let new_h = (update_acc && new_active).then(|| amm_pool_leaf_hash(&p));
            let old = self.liquidity_pools.insert(p.asset_id, p);
            let old_locked = old.as_ref().map_or(0, |o| o.reserve_xcr.bits() as u128);
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_locked + new_locked;
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| {
                        o.total_lp_shares > 0 || !o.reserve_xcr.is_zero() || o.reserve_asset > 0
                    })
                    .map(amm_pool_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        for (owner, aid, new_shares) in lp_updates {
            let old_s = self.amm_lp_shares.insert((owner, aid), new_shares);
            if update_acc {
                let old_h = old_s
                    .filter(|&s| s > 0)
                    .map(|s| amm_lp_leaf_hash(&owner, &aid, s));
                let new_h = (new_shares > 0).then(|| amm_lp_leaf_hash(&owner, &aid, new_shares));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }
}
