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
//! **Drops (`xcrdrop1_`).**
//!
//! Funds `N` (`1..=100`) equal shares. The secret in the link derives a claim keypair; the drop
//! commits to its public key, and each claim is that key's signature over (drop, claimant, chain),
//! so a claim seen in transit cannot be redirected. One claim per Pocket, none after expiry; after
//! expiry only the creator's signed reclaim takes back the unclaimed shares.
use xcr_crypto::{Keypair, PublicKey, Signature, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode_array, hex_encode_into};
/// Shareable viral Red-Packet link (`xcrdrop1_<128-hex>` = `drop_id || drop_secret`).
pub fn encode_drop_uri(drop_id: &Hash32, drop_secret: &[u8; 32]) -> String {
    let mut s = String::with_capacity(9 + 128);
    s.push_str("xcrdrop1_");
    hex_encode_into(&mut s, drop_id.as_bytes());
    hex_encode_into(&mut s, drop_secret);
    s
}

pub fn decode_drop_uri(uri: &str) -> Option<(Hash32, [u8; 32])> {
    let hex_part = uri.trim().strip_prefix("xcrdrop1_")?;
    let raw = hex_decode_array::<64>(hex_part)?;
    let drop_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
    let secret: [u8; 32] = raw[32..64].try_into().ok()?;
    Some((drop_id, secret))
}

/// Seed of the key a drop's link holds: the drop secret derives a full account-scheme keypair,
/// and a claim is a signature by that key, never the secret itself. A claim seen on the wire can
/// therefore not be copied and redirected to another Pocket.
fn drop_claim_seed(drop_secret: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.DROP.CLAIM_KEY.V1", &[drop_secret]).0
}

/// The keypair the drop secret derives (hybrid Schnorr + ML-DSA-65, like every account key).
pub fn drop_claim_keypair(drop_secret: &[u8; 32]) -> Keypair {
    Keypair::from_seed(crate::keys::ACCOUNT_SCHEME, drop_claim_seed(drop_secret))
}

/// What `CreateDrop` commits to: the hash of the claim key's public key.
pub fn drop_claim_key_root(claim_pubkey: &PublicKey) -> Hash32 {
    Hash32::from_bytes(*claim_pubkey.to_address().as_bytes())
}

/// The claim key root a drop secret commits to.
pub fn drop_claim_key_root_of_secret(drop_secret: &[u8; 32]) -> Hash32 {
    drop_claim_key_root(&drop_claim_keypair(drop_secret).public_key())
}

pub fn drop_create_digest(
    chain: &ChainDomain,
    creator: &Address,
    each_amount: Amount,
    max_claims: u16,
    claim_key_root: &Hash32,
    expiry_unix: u64,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.CREATE.V3",
        chain,
        &[
            creator.as_bytes(),
            &each_amount.bits().to_le_bytes(),
            &max_claims.to_le_bytes(),
            claim_key_root.as_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_drop_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    fee: Amount,
) -> Result<SignedDrop, &'static str> {
    if each_amount.is_zero() || !(1..=100).contains(&max_claims) {
        return Err("each_amount must be > 0 and max_claims in 1..=100");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let root = drop_claim_key_root_of_secret(&drop_secret);
    let drop_id = drop_create_digest(
        chain,
        &creator,
        each_amount,
        max_claims,
        &root,
        expiry_unix,
        fee,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, drop_id.as_bytes());
    let uri = encode_drop_uri(&drop_id, &drop_secret);
    Ok((creator, kp.public_key(), drop_id, root, uri, sig65))
}

/// What the drop's claim key signs to pay one share to `claimant` on this chain.
pub fn drop_claim_digest(chain: &ChainDomain, drop_id: &Hash32, claimant: &Address) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.CLAIM.V2",
        chain,
        &[drop_id.as_bytes(), claimant.as_bytes()],
    )
}

/// A signed claim of one share of a drop: the claim key the link's secret derives and the
/// claimant's own Pocket key both sign [`drop_claim_digest`].
pub struct SignedDropClaim {
    pub claimant: Address,
    pub claimant_pubkey: PublicKey,
    pub claimant_sig: Vec<u8>,
    pub claim_pubkey: PublicKey,
    pub claim_sig: Vec<u8>,
}

/// Signs a claim of one share of `drop_id` for the wallet of `master_seed`: the link's claim
/// key signs it (so the share can only go to this Pocket) and so does the claimant (so a
/// Pocket the claim opens is opened by its owner).
pub fn sign_drop_claim(
    chain: &ChainDomain,
    drop_secret: &[u8; 32],
    drop_id: &Hash32,
    master_seed: &[u8; 32],
) -> SignedDropClaim {
    let mut owner = crate::keys::pocket_keypair(master_seed);
    let claimant = owner.address();
    let digest = drop_claim_digest(chain, drop_id, &claimant);
    let mut kp = drop_claim_keypair(drop_secret);
    SignedDropClaim {
        claimant,
        claimant_pubkey: owner.public_key(),
        claimant_sig: crate::keys::sign_self_contained(&mut owner, digest.as_bytes()),
        claim_pubkey: kp.public_key(),
        claim_sig: crate::keys::sign_self_contained(&mut kp, digest.as_bytes()),
    }
}

/// Checks a drop claim: `claim_pubkey` must be the key the drop committed to, and it and the
/// claimant's own key must both have signed this drop and this claimant on this chain.
#[allow(clippy::too_many_arguments)]
pub fn verify_drop_claim(
    chain: &ChainDomain,
    claim_key_root: &Hash32,
    drop_id: &Hash32,
    claimant: &Address,
    claimant_pubkey: &PublicKey,
    claimant_sig: &[u8],
    claim_pubkey: &PublicKey,
    claim_sig: &[u8],
) -> bool {
    let digest = drop_claim_digest(chain, drop_id, claimant);
    drop_claim_key_root(claim_pubkey) == *claim_key_root
        && Signature::from_bytes(claim_sig)
            .is_some_and(|s| claim_pubkey.verify(digest.as_bytes(), &s))
        && crate::keys::verify_pocket_sig(claimant_pubkey, claimant, &digest, claimant_sig)
}

/// What a drop's creator signs to take back the unclaimed shares after expiry.
pub fn drop_reclaim_digest(chain: &ChainDomain, drop_id: &Hash32, creator: &Address) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.RECLAIM.V1",
        chain,
        &[drop_id.as_bytes(), creator.as_bytes()],
    )
}

/// The creator's signed reclaim of an expired drop: `(creator, creator_pubkey, sig)`.
pub fn sign_drop_reclaim(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    drop_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let digest = drop_reclaim_digest(chain, drop_id, &creator);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (creator, kp.public_key(), sig)
}

pub type SignedDrop = (Address, PublicKey, Hash32, Hash32, String, Vec<u8>);
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_uri_round_trips() {
        let (_, pk, drop_id, _, uri, sig) = sign_drop_create(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            Amount::from_credits(1).unwrap(),
            5,
            [0x77; 32],
            1_900_000_000,
            Amount::from_bits(500),
        )
        .unwrap();
        let (parsed_id, parsed_sec) = decode_drop_uri(&uri).unwrap();
        assert_eq!(parsed_id, drop_id);
        assert_eq!(parsed_sec, [0x77; 32]);
        assert!(crate::held_payments::verify_gift_or_burn_sig(
            &pk,
            &pk.to_address(),
            &drop_id,
            &sig
        ));
    }

    #[test]
    fn drop_claim_binds_the_claimant_and_the_chain() {
        let secret = [0x5c; 32];
        let (_, _, drop_id, root, _, _) = sign_drop_create(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            Amount::from_credits(1).unwrap(),
            2,
            secret,
            1_900_000_000,
            Amount::from_bits(500),
        )
        .unwrap();
        assert_eq!(root, drop_claim_key_root_of_secret(&secret));
        let check = |chain: &ChainDomain, c: &SignedDropClaim, claimant: &Address| {
            verify_drop_claim(
                chain,
                &root,
                &drop_id,
                claimant,
                &c.claimant_pubkey,
                &c.claimant_sig,
                &c.claim_pubkey,
                &c.claim_sig,
            )
        };
        let bob = sign_drop_claim(&crate::TEST_CHAIN, &secret, &drop_id, &[0xb0; 32]);
        assert!(check(&crate::TEST_CHAIN, &bob, &bob.claimant));
        // Copied and retargeted to Mallory, with Mallory's own signature: refused.
        let mallory = sign_drop_claim(&crate::TEST_CHAIN, &[0x01; 32], &drop_id, &[0x66; 32]);
        let stolen = SignedDropClaim {
            claim_pubkey: bob.claim_pubkey,
            claim_sig: bob.claim_sig.clone(),
            ..mallory
        };
        assert!(!check(&crate::TEST_CHAIN, &stolen, &stolen.claimant));
        // Another chain: refused.
        let mut other = crate::TEST_CHAIN;
        other.genesis_hash = Hash32::from_bytes([0xee; 32]);
        assert!(!check(&other, &bob, &bob.claimant));
        // A key the drop did not commit to: refused even with valid signatures.
        let wrong = sign_drop_claim(&crate::TEST_CHAIN, &[0x5d; 32], &drop_id, &[0xb0; 32]);
        assert!(!check(&crate::TEST_CHAIN, &wrong, &wrong.claimant));
    }
}
