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
//! **Registering an account's escape root.**
//!
//! The escape key is a hash-only key from the same seed as the account key. The owner registers
//! its root once, for the day the account's ordinary signatures can be forged. Changing the
//! account's key, including a change signed by this key, stays in `key_rotation`.

use super::{KeyRecord, authorised_spend_key};
use xcr_crypto::{
    ForsStatelessKeypair, ForsStatelessPublicKey, PublicKey, Signature, chain_domain_hash,
    domain_hash,
};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// Domain tag for a wallet's escape key.
pub const ESCAPE_KEY_TAG: &str = "XCR.WALLET.ESCAPE_KEY.V1";

/// The wallet's hash-only escape keypair. It comes from the same seed as the account key, so
/// it protects against the account's signature algorithms being broken, not against the seed
/// being stolen. Building it hashes 8,192 leaves.
pub fn escape_keypair(master_seed: &[u8; 32]) -> ForsStatelessKeypair {
    ForsStatelessKeypair::from_seed(domain_hash(ESCAPE_KEY_TAG, &[master_seed]).0)
}

/// What the account's active key signs to register its escape root. Also the operation's id.
pub fn escape_root_register_digest(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
) -> Hash32 {
    escape_root_register_digest_for(chain, account, active_pubkey, escape_root, fee, false)
}

/// [`escape_root_register_digest`], or with `escape_signed_only` the digest of a registration
/// that also opts the account into accepting only key changes signed by the escape key. The two
/// use different domains, so neither signature can be read as the other.
pub fn escape_root_register_digest_for(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
) -> Hash32 {
    chain_domain_hash(
        if escape_signed_only {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER_ESCAPE_ONLY.V1"
        } else {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER.V2"
        },
        chain,
        &[
            account.as_bytes(),
            &[active_pubkey.scheme as u8],
            active_pubkey.merkle_root.as_bytes(),
            escape_root.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs registering `escape` as the escape key of the wallet's own account, which must not
/// have rotated yet: `(account, pubkey, tx_id, signature)`. With `escape_signed_only` the
/// account accepts only key changes signed by the escape key from then on.
pub fn sign_escape_root_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    escape: &ForsStatelessPublicKey,
    fee: Amount,
    escape_signed_only: bool,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let account = kp.address();
    let pubkey = kp.public_key();
    let tx_id = escape_root_register_digest_for(
        chain,
        &account,
        &pubkey,
        &escape.root,
        fee,
        escape_signed_only,
    );
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    (account, pubkey, tx_id, sig)
}

/// Why registering an escape root is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeRootError {
    /// The key is not the account's active key.
    NotTheActiveKey,
    /// The signature is not the active key's over the registration.
    BadSignature,
    /// The account already has an escape root. It is set once.
    AlreadyRegistered,
}

impl core::fmt::Display for EscapeRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotTheActiveKey => "that key may not act for this account",
            Self::BadSignature => "invalid escape key registration signature",
            Self::AlreadyRegistered => "this account already has an escape key; it is set once",
        })
    }
}

/// The key record to store when `account` registers `escape_root`.
///
/// The root is set once and never replaced. The reason: the escape key exists for the day the
/// account's ordinary signatures can be forged. If the ordinary key could replace the root, a
/// forger would replace it first.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_registration(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
    sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    if !authorised_spend_key(account, current_key_record, presented_pubkey) {
        return Err(EscapeRootError::NotTheActiveKey);
    }
    if current_key_record.is_some_and(|r| r.escape_root.is_some()) {
        return Err(EscapeRootError::AlreadyRegistered);
    }
    let digest = escape_root_register_digest_for(
        chain,
        account,
        presented_pubkey,
        escape_root,
        fee,
        escape_signed_only,
    );
    if !Signature::from_bytes(sig).is_some_and(|s| presented_pubkey.verify(digest.as_bytes(), &s)) {
        return Err(EscapeRootError::BadSignature);
    }
    Ok(KeyRecord {
        generation: current_key_record.map_or(0, |r| r.generation),
        active_pubkey: *presented_pubkey,
        escape_root: Some(*escape_root),
        escape_signed_only,
    })
}

