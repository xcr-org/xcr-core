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
//! **Held payments.**
//!
//! Holds `XCR` on-chain for a `recipient_address` that may not be registered yet. If nobody
//! claims it, the network returns it to the sender at the first epoch seal at or after
//! `expiry_unix`; nobody has to ask. Claiming creates and funds the recipient's `Spending Pocket`
//! in one round trip.
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
pub fn held_payment_create_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient_address: &Address,
    amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HELD_PAYMENT.CREATE.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient_address.as_bytes(),
            &amount.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_held_payment_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient_address: &Address,
    amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount.is_zero() {
        return Err("held payment amount must be > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let id = held_payment_create_digest(
        chain,
        &sender,
        recipient_address,
        amount,
        expiry_unix,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, id.as_bytes());
    Ok((sender, kp.public_key(), id, sig65))
}

pub fn held_payment_claim_digest(
    chain: &ChainDomain,
    claim_id: &Hash32,
    actor: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HELD_PAYMENT.CLAIM.V2",
        chain,
        &[claim_id.as_bytes(), actor.as_bytes()],
    )
}

pub fn sign_held_payment_claim(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    claim_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let actor = kp.address();
    let digest = held_payment_claim_digest(chain, claim_id, &actor);
    let sig65 = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (actor, kp.public_key(), digest, sig65)
}
/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_gift_or_burn_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_gift_or_burn_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_gift_or_burn_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        sig65,
    )
}

/// [`verify_gift_or_burn_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_gift_or_burn_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, sig65)
}
