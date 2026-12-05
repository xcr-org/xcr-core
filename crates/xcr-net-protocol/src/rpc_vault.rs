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

//! Wire format for on-chain Safety Vaults (`VaultState` + WOTS+ guardian cancel).
//!
//! This file holds the records those messages carry and the layout of each. The messages
//! themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Bytes, Flag01, Hash, List8, Pubkey, Raw, U64};
use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, Hash32};

/// Maximum WOTS+ or hybrid multisig signature bytes accepted on Vault/Legacy actions.
pub const MAX_VAULT_OR_LEGACY_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES;
/// Maximum pending withdrawals returned in a `VaultInfo` snapshot.
pub const MAX_VAULT_PENDING_WIRE: usize = 64;

/// Deposits `amount` from `owner`'s `Pocket` into their on-chain 24-hour `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultDepositWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub timelock_ms: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Queues a time-locked withdrawal of `amount` to `destination` from `owner`'s on-chain `VaultState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultQueueWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub destination: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Immediately cancels queued withdrawal `withdrawal_id` on `owner`'s `VaultState`, signed by
/// either `owner`'s hybrid account key OR `owner`'s registered WOTS+ `GuardianKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultCancelWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub withdrawal_id: u64,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Snapshot of an account's on-chain `VaultState` (`(id, destination, amount, unlock_at_ms)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultInfoWire {
    pub owner: Address,
    pub balance: Amount,
    pub timelock_ms: u64,
    pub now_ms: u64,
    pub has_active_guardian: bool,
    pub pending: Vec<(u64, Address, Amount, u64)>,
    /// The number the vault will give the next withdrawal it queues (`1` for a vault that has
    /// never queued one). Numbers already cancelled or paid out are gone from `pending`, so
    /// this is the only way to know it.
    pub next_withdrawal_id: u64,
}

/// A signature on a vault action: the owner's, a guardian's WOTS+ signature or a multisig.
const VAULT_SIG: Bytes = Bytes(MAX_VAULT_OR_LEGACY_SIG_BYTES);

struct_codec! {
    pub(crate) Deposit for VaultDepositWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, amount: Amt, timelock_ms: U64, fee: Amt,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    pub(crate) QueueWithdrawal for VaultQueueWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, destination: Addr, amount: Amt, fee: Amt,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    pub(crate) EmergencyCancel for VaultCancelWire {
        tx_id: Hash, owner: Addr, withdrawal_id: U64, actor_pubkey: Pubkey,
        is_guardian_wots: Flag01, salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    /// A vault with its queued withdrawals, at most [`MAX_VAULT_PENDING_WIRE`].
    pub(crate) Vault for VaultInfoWire {
        owner: Addr, balance: Amt, timelock_ms: U64, now_ms: U64, has_active_guardian: Flag01,
        pending: List8(0..=MAX_VAULT_PENDING_WIRE, (U64, Addr, Amt, U64)),
        next_withdrawal_id: U64,
    }
}

#[cfg(test)]
mod tests;
