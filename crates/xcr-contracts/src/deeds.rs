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
//! **Deeds.**
//!
//! A unique, one-of-a-kind bearer item (an event seat, a warranty, a licence, a bill of
//! lading) with an immutable `content_hash`. Only the holder can move it: there is no
//! "approve someone else to move it" permission for a drainer to abuse.
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
#[allow(clippy::too_many_arguments)]
pub fn deed_issue_digest(
    chain: &ChainDomain,
    issuer: &Address,
    recipient: &Address,
    collection: &str,
    title: &str,
    content_hash: &Hash32,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.DEED.ISSUE.V2",
        chain,
        &[
            issuer.as_bytes(),
            recipient.as_bytes(),
            collection.as_bytes(),
            title.as_bytes(),
            content_hash.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_deed_issue(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    collection: &str,
    title: &str,
    content_hash: Hash32,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !(1..=24).contains(&collection.trim().len()) || !(1..=48).contains(&title.trim().len()) {
        return Err("collection must be 1..=24 bytes and title 1..=48 bytes");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let issuer = kp.address();
    let aid = deed_issue_digest(
        chain,
        &issuer,
        recipient,
        collection.trim(),
        title.trim(),
        &content_hash,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, aid.as_bytes());
    Ok((issuer, kp.public_key(), aid, sig65))
}

pub fn deed_transfer_digest(
    chain: &ChainDomain,
    deed_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.DEED.TRANSFER.V2",
        chain,
        &[
            deed_id.as_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_deed_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    deed_id: &Hash32,
    recipient: &Address,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let xid = deed_transfer_digest(chain, deed_id, &sender, recipient, fee, &salt);
    let sig65 = crate::keys::sign_self_contained(&mut kp, xid.as_bytes());
    (sender, kp.public_key(), xid, sig65)
}
/// The fixed content hash of a deed made from a text description (a seat, a serial number,
/// the terms of a warranty). Anyone holding the same text can check it against the deed.
pub fn deed_content_hash(content: &str) -> Hash32 {
    domain_hash("XCR.DEED.CONTENT.V1", &[content.as_bytes()])
}
/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_deed_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_deed_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_deed_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        sig65,
    )
}

/// [`verify_deed_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_deed_sig_in(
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
    fn unique_deed_verifies() {
        let rcpt = Address::from_bytes([0x99; 32]);
        let content = domain_hash("TEST.DEED", &[b"Seat Row A #12"]);
        let (iss, pk, aid, sig) = sign_deed_issue(
            &crate::TEST_CHAIN,
            &[0x12; 32],
            &rcpt,
            "DEVCON-VIP",
            "Row A Seat 12",
            content,
            Amount::from_bits(500),
            [3u8; 16],
        )
        .unwrap();
        assert!(verify_deed_sig(&pk, &iss, &aid, &sig));
    }
}
