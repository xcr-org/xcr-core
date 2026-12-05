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
//! **Restricted keys.**
//!
//! A hot key limited by consensus to `KEY_ROLE_POLL_ONLY (1)` or `KEY_ROLE_TRADE_ONLY (2)`.
//! Consensus never lets it transfer or withdraw the owner's funds. An owner binds a trade-only
//! key with a price band and daily caps ([`sign_trade_key_bind`], rules in
//! `xcr_contracts::restricted_keys`).
use xcr_crypto::PublicKey;
use xcr_types::ChainDomain;
use xcr_types::{Address, Amount, Hash32};

pub use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, TRADE_KEY_DAY_SECS, TradeKeyBand,
    TradeKeyBandError, TradeKeyBindError, TradeKeyOrderError, TradeKeyUsage, check_trade_key_order,
    check_trade_key_order_with_caps, restricted_key_bind_digest, restricted_key_signing_digest,
    restricted_key_use_digest, sign_trade_key_bind, trade_key_bind_digest,
    verify_restricted_key_sig, verify_trade_key_bind,
};

pub fn sign_restricted_key_bind_with_fee(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    role: u8,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if role > KEY_ROLE_TRADE_ONLY {
        return Err("restricted key role must be 0 (Revoke), 1 (PollOnly), or 2 (TradeOnly)");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = restricted_key_bind_digest(chain, &owner, proxy_pubkey, role, &salt);
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig65))
}

pub fn sign_restricted_key_bind(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    sign_restricted_key_bind_with_fee(
        chain,
        owner_seed,
        proxy_pubkey,
        role,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        salt,
    )
}

/// Signs one use of a restricted key. `bind_id` is the id of the key's bind in force (from
/// the node request `GetRestrictedKey`, or the owner): a use signed under an
/// earlier bind is refused once the key is revoked or bound again.
#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use_with_fee(
    chain: &ChainDomain,
    proxy_seed: &[u8; 32],
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    fee: Amount,
    salt: [u8; 16],
) -> (PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(proxy_seed);
    let tx_id = restricted_key_use_digest(
        chain,
        owner,
        bind_id,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        &salt,
    );
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    (kp.public_key(), tx_id, sig65)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use(
    chain: &ChainDomain,
    proxy_seed: &[u8; 32],
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    salt: [u8; 16],
) -> (PublicKey, Hash32, Vec<u8>) {
    let default_fee = if role == KEY_ROLE_POLL_ONLY {
        Amount::ZERO
    } else {
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS)
    };
    sign_restricted_key_use_with_fee(
        chain,
        proxy_seed,
        owner,
        bind_id,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        default_fee,
        salt,
    )
}
