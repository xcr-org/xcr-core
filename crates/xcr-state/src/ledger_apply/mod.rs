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

//! Applying a log record to the in-memory state.

mod accounts;
mod cancel_copilot;
mod cancellable_sends;
mod checks;
mod deeds;
mod deposit_filters;
mod drops;
mod endorsements;
mod free_transfers;
mod group_pledges;
mod handles;
mod held_payments;
mod htlc;
mod keys;
mod lanes;
mod legacy;
mod limited_keys;
mod liquidity_pools;
mod milestone_pledges;
mod offline_allowance;
mod orders;
mod paychan;
mod polls;
mod pq_pool;
mod prices;
mod script_vaults;
mod seal;
mod tokens;
mod vault;

use xcr_types::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredOrder;
use crate::state_leaves::{asset_bal_leaf_hash, null_leaf_hash, order_leaf_hash, pocket_leaf_hash};
use crate::wal_record::WalRecord;

impl LedgerState {
    pub fn insert_nullifier_mem(&mut self, n: Hash32, update_acc: bool) {
        if self.spent_nullifiers.insert(n) && update_acc {
            self.state_tree.insert(null_leaf_hash(&n));
        }
    }

    pub fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        self.mark_state_dirty();
        let debits = crate::pocket_spending::contract_debits(&self.pockets, &record);
        self.apply_record_in_memory(record, update_acc);
        if !debits.is_empty() {
            self.charge_contract_debits(debits, update_acc);
        }
    }

    fn apply_record_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        match record {
            WalRecord::OpenSeal { epoch, time_unix } => self.apply_open_seal(epoch, time_unix),
            WalRecord::RecordSealCompute {
                epoch,
                settled_fees,
                authors,
            } => self.apply_record_seal_compute(epoch, settled_fees, authors, update_acc),
            WalRecord::RestoreReleaseHandover {
                summary,
                day_compute,
            } => {
                self.apply_restore_release_handover(summary, day_compute, update_acc);
            }
            WalRecord::UpsertPocket {
                address,
                public_key,
                state,
            } => self.apply_upsert_pocket(address, public_key, state, update_acc),
            WalRecord::PublishKeyBundle { address, bundle } => {
                self.apply_publish_key_bundle(address, bundle);
            }
            WalRecord::RecordFastFinality {
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_worker: _,
                fee_burned,
                nullifier,
                epoch,
            } => self.apply_record_fast_finality(
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_burned,
                nullifier,
                epoch,
                update_acc,
            ),
            WalRecord::RecordEpochSettlement {
                epoch,
                minted_emission,
                worker_fees: _,
                burned_fees,
                payouts,
            } => self.apply_record_epoch_settlement(epoch, minted_emission, burned_fees, payouts),
            WalRecord::UpsertVault {
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
            } => self.apply_upsert_vault(
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
                update_acc,
            ),
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                vault,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_vault_state(
                tx_id,
                owner,
                vault,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            } => self.apply_keep_stealth_remainder(one_time_address, amount, update_acc),
            WalRecord::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_pocket,
                new_pocket_balance,
                fee_burned,
                claim_nullifier,
            } => self.apply_claim_stealth_utxo(
                tx_id,
                one_time_address,
                claimant_pocket,
                new_pocket_balance,
                fee_burned,
                claim_nullifier,
                update_acc,
            ),
            WalRecord::UpsertHtlc {
                htlc,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_htlc(htlc, pocket_updates, fee_burned, update_acc),
            WalRecord::UpsertPayChan {
                channel,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_pay_chan(channel, pocket_updates, fee_burned, update_acc),
            WalRecord::SettleCheck {
                check_id,
                pocket_updates,
                fee_burned,
                auto_onboard_pocket,
            } => self.apply_settle_check(
                check_id,
                pocket_updates,
                fee_burned,
                auto_onboard_pocket,
                update_acc,
            ),
            WalRecord::UpsertScriptVault {
                vault,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_script_vault(vault, pocket_updates, fee_burned, update_acc),
            WalRecord::UpsertSessionState {
                tx_id,
                state,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_session_state(
                tx_id,
                state,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_token(
                tx_id,
                asset,
                balance_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertGroupPledge {
                tx_id,
                group_pledge,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_group_pledge(
                tx_id,
                group_pledge,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_order_book(
                tx_id,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertHandle {
                tx_id,
                handle,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_handle(tx_id, handle, pocket_updates, fee_burned, update_acc),
            WalRecord::ReleaseHandle {
                tx_id,
                name,
                pocket_updates,
                fee_burned,
            } => self.apply_release_handle(tx_id, name, pocket_updates, fee_burned, update_acc),
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_lane_or_bundle(
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_deed(deed, update_acc);
                self.apply_endorsement(endorsement, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_poll_and_delegate(poll, delegate_update, update_acc);
                self.apply_shield(shield, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_offline_allowance(
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertCancellableSend {
                tx_id,
                send,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_cancellable_send(
                tx_id,
                send,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertCopilot {
                tx_id,
                copilot,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_copilot(tx_id, copilot, pocket_updates, fee_burned, update_acc),
            WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_milestone_pledge(
                tx_id,
                pledge,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertLegacyState { owner, state } => {
                self.apply_upsert_legacy_state(owner, state, update_acc);
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                self.apply_upsert_estate_escrow(owner, escrow, update_acc);
            }
            WalRecord::SetKeyRecord {
                tx_id,
                address,
                record,
                fee_burned,
                pocket_updates,
            } => self.apply_set_key_record(
                tx_id,
                address,
                record,
                fee_burned,
                pocket_updates,
                update_acc,
            ),
            WalRecord::Archive(rec) => self.apply_archive_mem(rec, update_acc),
            WalRecord::SetPqPoolFastState { anchors, frozen } => {
                self.apply_set_pq_pool_fast_state(anchors, frozen, update_acc);
            }
            WalRecord::SetSignalTally { last_epoch, rows } => {
                self.apply_set_signal_tally(last_epoch, rows, update_acc);
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                self.apply_record_spent_nullifiers(nullifiers, update_acc);
            }
            rec @ WalRecord::UpsertGuardianKey { .. } => {
                self.apply_upsert_guardian_key(rec, update_acc);
            }
            rec
            @ (WalRecord::UpsertLimitedKeyLimits { .. } | WalRecord::LimitedKeySpendNote(_)) => {
                self.apply_limited_key_records(rec, update_acc);
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_pq_pool(
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_liquidity_pool(
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_oracle_report(oracle_report, update_acc);
                self.apply_free_slot(free_slot);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertHeldGiftOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_pocket,
                asset_supply_update,
                asset_updates,
                pocket_updates,
                total_burned_delta,
            } => {
                self.apply_auto_onboard_pocket(auto_onboard_pocket, update_acc);
                self.apply_held_payment(held_payment, update_acc);
                self.apply_drop(drop_entry, update_acc);
                self.apply_asset_supply_update(asset_supply_update, update_acc);
                self.apply_dex_and_asset_updates(Vec::new(), asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, total_burned_delta, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertTradeKey {
                tx_id,
                key,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_trade_key(
                tx_id,
                key,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => self.apply_upsert_restricted_key(
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
        }
    }

    pub fn apply_dex_and_asset_updates(
        &mut self,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        update_acc: bool,
    ) {
        for ord in order_updates {
            let oid = ord.order_id;
            let ord_seq = ord.seq_priority;
            let new_active = !ord.closed && ord.remaining_units > 0;
            let new_locked = if !ord.closed {
                ord.escrowed_xcr.bits() as u128
            } else {
                0
            };
            let new_h = (update_acc && new_active).then(|| order_leaf_hash(&ord));
            let old = self.book_orders.insert(oid, ord);
            let old_locked = old
                .as_ref()
                .filter(|o| !o.closed)
                .map_or(0, |o| o.escrowed_xcr.bits() as u128);
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_locked + new_locked;
            if ord_seq > self.max_order_seq {
                self.max_order_seq = ord_seq;
            } else if old
                .as_ref()
                .is_some_and(|o| o.seq_priority == self.max_order_seq && ord_seq < o.seq_priority)
            {
                self.max_order_seq = self
                    .book_orders
                    .values()
                    .map(|o| o.seq_priority)
                    .max()
                    .unwrap_or(0);
            }
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| !o.closed && o.remaining_units > 0)
                    .map(order_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        for (owner, aid, new_units) in asset_updates {
            let old_units = self.asset_balances.insert((owner, aid), new_units);
            if update_acc {
                let old_h = old_units
                    .filter(|&u| u > 0)
                    .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                let new_h = (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }

    pub fn apply_pocket_and_burn_updates(
        &mut self,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        for (addr, new_bal) in pocket_updates {
            if let Some(sp) = self.pockets.get_mut(&addr) {
                let old_bal = sp.state.balance;
                let old_p = pocket_leaf_hash(&addr, &sp.state);
                sp.state.balance = new_bal;
                self.pockets_total_bits =
                    self.pockets_total_bits - (old_bal.bits() as u128) + (new_bal.bits() as u128);
                if update_acc {
                    let new_p = pocket_leaf_hash(&addr, &sp.state);
                    self.state_tree.replace(Some(&old_p), Some(new_p));
                }
            }
        }
        if !fee_burned.is_zero() {
            self.circulating_supply = self
                .circulating_supply
                .checked_sub(fee_burned)
                .unwrap_or(Amount::ZERO);
            self.total_burned = self.total_burned.saturating_add(fee_burned);
        }
    }
}
