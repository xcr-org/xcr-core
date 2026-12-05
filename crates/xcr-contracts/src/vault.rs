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
//! **On-chain safety vaults.**
//!
//! `VaultState` deposits, queued withdrawals, and a WOTS+ guardian emergency cancel.
use xcr_crypto::{
    Keypair, OneTimeLeafStore, PublicKey, Signature, SignatureScheme, chain_domain_hash,
};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
/// Default on-chain Safety Vault timelock (`24 hours` = `86,400,000 ms`).
pub const DEFAULT_SAFETY_VAULT_TIMELOCK_MS: u64 = 86_400_000;
pub fn vault_deposit_digest(
    chain: &ChainDomain,
    owner: &Address,
    amount: Amount,
    timelock_ms: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.DEPOSIT.V2",
        chain,
        &[
            owner.as_bytes(),
            &amount.bits().to_le_bytes(),
            &timelock_ms.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn vault_queue_withdrawal_digest(
    chain: &ChainDomain,
    owner: &Address,
    destination: &Address,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.QUEUE_WITHDRAWAL.V2",
        chain,
        &[
            owner.as_bytes(),
            destination.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn vault_emergency_cancel_digest(
    chain: &ChainDomain,
    owner: &Address,
    withdrawal_id: u64,
    is_guardian_wots: bool,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.EMERGENCY_CANCEL.V2",
        chain,
        &[
            owner.as_bytes(),
            &withdrawal_id.to_le_bytes(),
            &[u8::from(is_guardian_wots)],
            salt,
        ],
    )
}
/// Signs a vault operation as the account owner, embedding the 1,984-byte
/// `HybridKeyBundle` when `kp` is a hybrid post-quantum keypair so verifiers can check the
/// signature even if the account has never spent before.
pub fn sign_vault_owner(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    kp.sign_publishing_key_bundle(digest.as_bytes())
        .unwrap_or_else(|| kp.sign(digest.as_bytes()))
        .to_bytes()
}
/// Signs a Vault emergency cancel or Legacy claim cancel with a WOTS+ Guardian keypair using its
/// crash-safe `OneTimeLeafStore`.
pub fn sign_guardian_cancel<S: OneTimeLeafStore>(
    guardian_kp: &mut Keypair,
    store: &mut S,
    digest: &Hash32,
) -> Result<(PublicKey, Vec<u8>), String> {
    if guardian_kp.public_key().scheme != SignatureScheme::WotsPlusMerkle {
        return Err("guardian keypair must use WotsPlusMerkle".to_owned());
    }
    let sig = guardian_kp
        .sign_one_time(digest.as_bytes(), store)
        .map_err(|e| format!("guardian one-time sign failed: {e}"))?;
    Ok((guardian_kp.public_key(), sig.to_bytes()))
}
/// Verifies an account owner's self-contained hybrid signature.
///
/// Stateless: valid if the account has not rotated its key. A node checks
/// through the ledger with [`verify_owner_sig_in`].
pub fn verify_owner_sig(
    owner: &Address,
    actor_pubkey: &PublicKey,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    verify_owner_sig_in(
        &crate::key_rotation::NotRotated,
        owner,
        actor_pubkey,
        digest,
        sig_bytes,
    )
}

/// [`verify_owner_sig`] as the ledger `keys` says: takes the key that may act for `owner` now
/// ([`crate::key_rotation::may_act`]).
pub fn verify_owner_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    owner: &Address,
    actor_pubkey: &PublicKey,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    let Some(sig) = Signature::from_bytes(sig_bytes) else {
        return false;
    };
    crate::key_rotation::may_act(keys, owner, actor_pubkey)
        && actor_pubkey.verify(digest.as_bytes(), &sig)
}

/// Verifies a WOTS+ guardian signature matching `active_guardian_root`.
///
/// The guardian key is separate from the account key, so key rotation does not apply.
/// [`verify_guardian_sig_in`] is the form a node calls.
pub fn verify_guardian_sig(
    actor_pubkey: &PublicKey,
    active_guardian_root: Option<Hash32>,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    verify_guardian_sig_in(actor_pubkey, active_guardian_root, digest, sig_bytes)
}

/// [`verify_guardian_sig`] checked the same way a node checks it. Rotation does not apply.
pub fn verify_guardian_sig_in(
    actor_pubkey: &PublicKey,
    active_guardian_root: Option<Hash32>,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    let Some(sig) = Signature::from_bytes(sig_bytes) else {
        return false;
    };
    let Some(expected_root) = active_guardian_root else {
        return false;
    };
    actor_pubkey.scheme == SignatureScheme::WotsPlusMerkle
        && expected_root != Hash32::ZERO
        && actor_pubkey.merkle_root == expected_root
        && actor_pubkey.verify(digest.as_bytes(), &sig)
}
