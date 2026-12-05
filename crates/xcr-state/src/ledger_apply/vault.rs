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

//! UpsertVault and UpsertVaultState.

use xcr_types::{Address, Amount, Hash32, VaultState};

use crate::ledger_state::LedgerState;
use crate::state_leaves::{vault_leaf_hash, vault_locked_bits};

impl LedgerState {
    /// Updates a `Savings Vault` (`balance` + queued `pending` withdrawals) in memory while
    /// maintaining `locked_contracts_total_bits` and the [`RadixMerkleSet`] state commitment.
    pub fn set_vault_state(&mut self, owner: Address, vault: VaultState) {
        self.mark_state_dirty();
        self.upsert_vault_mem(owner, vault, true);
    }

    pub fn upsert_vault_mem(&mut self, owner: Address, vault: VaultState, update_acc: bool) {
        let new_locked = vault_locked_bits(&vault);
        let new_h = update_acc.then(|| vault_leaf_hash(&owner, &vault));
        let old = self.vaults.insert(owner, vault);
        let old_locked = old.as_ref().map_or(0, vault_locked_bits);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_h = old.as_ref().map(|o| vault_leaf_hash(&owner, o));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    pub(super) fn apply_upsert_vault(
        &mut self,
        owner: Address,
        timelock_ms: u64,
        balance: Amount,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
        update_acc: bool,
    ) {
        self.upsert_vault_mem(
            owner,
            VaultState::new(balance, timelock_ms, guardian_threshold, pq_guardian_root),
            update_acc,
        );
    }

    pub(super) fn apply_upsert_vault_state(
        &mut self,
        tx_id: Option<Hash32>,
        owner: Address,
        vault: VaultState,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        self.upsert_vault_mem(owner, vault, update_acc);
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        if let Some(id) = tx_id {
            self.insert_nullifier_mem(id, update_acc);
            self.finalized_txs.insert(id);
        }
    }
}
