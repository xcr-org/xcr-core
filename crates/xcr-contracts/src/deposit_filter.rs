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
//! **Deposit filter.**
//!
//! A merchant, exchange or treasury can set a `min_deposit` and a sender allowlist on *their own*
//! `Spending Pocket`, to refuse unwanted `1-bit` dust.
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
pub fn deposit_filter_digest(
    chain: &ChainDomain,
    owner: &Address,
    min_deposit: Amount,
    strict_allowlist_only: bool,
    allowlist: &[Address],
    salt: &[u8; 16],
) -> Hash32 {
    let mut list_bytes = Vec::with_capacity(allowlist.len() * 32);
    for a in allowlist {
        list_bytes.extend_from_slice(a.as_bytes());
    }
    chain_domain_hash(
        "XCR.POCKET.DEPOSIT_FILTER.V2",
        chain,
        &[
            owner.as_bytes(),
            &min_deposit.bits().to_le_bytes(),
            &[strict_allowlist_only as u8],
            &list_bytes,
            salt,
        ],
    )
}

pub fn sign_deposit_filter(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    min_deposit: Amount,
    strict_allowlist_only: bool,
    allowlist: &[Address],
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if allowlist.len() > 16 {
        return Err("deposit filter allowlist supports at most 16 addresses");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let owner = kp.address();
    let tx_id = deposit_filter_digest(
        chain,
        &owner,
        min_deposit,
        strict_allowlist_only,
        allowlist,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig65))
}
/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_shield_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_shield_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_shield_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        sig65,
    )
}

/// [`verify_shield_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_shield_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, sig65)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_filter_signature_verifies() {
        let prop = crate::keys::pocket_keypair(&[0x21; 32]).address();
        let (own, opk, sid, ssig) = sign_deposit_filter(
            &crate::TEST_CHAIN,
            &[0x55; 32],
            Amount::from_chips(5).unwrap(),
            false,
            &[prop],
            [2u8; 16],
        )
        .unwrap();
        assert!(verify_shield_sig(&opk, &own, &sid, &ssig));
    }
}
