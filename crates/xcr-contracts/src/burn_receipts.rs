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
//! **Burn receipts.**
//!
//! Burns `XCR` or a token's supply on-chain, with a fixed `burn_memo` and a receipt id anyone
//! can check.
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::hex_encode_into;
pub fn burn_receipt_digest(
    burner: &Address,
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: &[u8; 16],
) -> Hash32 {
    let mut aid_tag = [0u8; 33];
    if let Some(a) = asset_id {
        aid_tag[0] = 1;
        aid_tag[1..33].copy_from_slice(a.as_bytes());
    }
    domain_hash(
        "XCR.BURN_RECEIPT.V1",
        &[
            burner.as_bytes(),
            &aid_tag,
            &amount_bits_or_units.to_le_bytes(),
            memo.as_bytes(),
            salt,
        ],
    )
}

pub fn burn_receipt_signing_digest(chain: &ChainDomain, burn_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.BURN_RECEIPT.FEE_SIGN.V3",
        chain,
        &[burn_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

pub fn sign_burn_receipt_with_fee(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount_bits_or_units == 0 || memo.len() > 48 {
        return Err("burn amount must be > 0 and memo <= 48 bytes");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let burner = kp.address();
    let burn_id = burn_receipt_digest(&burner, asset_id, amount_bits_or_units, memo, &salt);
    let sign_msg = burn_receipt_signing_digest(chain, &burn_id, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((burner, kp.public_key(), burn_id, sig65))
}

pub fn sign_burn_receipt(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    sign_burn_receipt_with_fee(
        chain,
        master_seed,
        asset_id,
        amount_bits_or_units,
        memo,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        salt,
    )
}

/// Prefix of a shareable burn receipt.
pub const BURN_RECEIPT_PREFIX: &str = "xcrburn1_";

/// Everything a burn's id is made from, so anyone holding it can recompute the id and ask any
/// node whether that burn is on chain. The node records a burn only after checking the burner's
/// signature over [`burn_receipt_signing_digest`]: the id, the fee, and this network's chain
/// and genesis. A recorded id proves the burner destroyed exactly this amount with exactly
/// this memo on that network. Shared as `xcrburn1_<hex>`; the wallet that burned keeps one per burn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnReceipt {
    pub burner: Address,
    /// `None` burns XCR (`amount` in bits); `Some` burns that token's units.
    pub asset_id: Option<Hash32>,
    pub amount: u64,
    pub memo: String,
    pub salt: [u8; 16],
}

impl BurnReceipt {
    /// The burn's id, as the node records it.
    pub fn burn_id(&self) -> Hash32 {
        burn_receipt_digest(
            &self.burner,
            self.asset_id.as_ref(),
            self.amount,
            &self.memo,
            &self.salt,
        )
    }

    /// `xcrburn1_` + hex of `burner(32) | tag(1) [| asset(32)] | amount(8 LE) | salt(16) | memo`.
    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(32 + 33 + 8 + 16 + self.memo.len());
        raw.extend_from_slice(self.burner.as_bytes());
        match &self.asset_id {
            Some(a) => {
                raw.push(1);
                raw.extend_from_slice(a.as_bytes());
            }
            None => raw.push(0),
        }
        raw.extend_from_slice(&self.amount.to_le_bytes());
        raw.extend_from_slice(&self.salt);
        raw.extend_from_slice(self.memo.as_bytes());
        let mut s = String::with_capacity(BURN_RECEIPT_PREFIX.len() + raw.len() * 2);
        s.push_str(BURN_RECEIPT_PREFIX);
        hex_encode_into(&mut s, &raw);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let raw = xcr_codec::hex::hex_decode(uri.trim().strip_prefix(BURN_RECEIPT_PREFIX)?)?;
        let burner = Address::from_bytes(raw.get(0..32)?.try_into().ok()?);
        let (asset_id, rest) = match *raw.get(32)? {
            0 => (None, raw.get(33..)?),
            1 => (
                Some(Hash32::from_bytes(raw.get(33..65)?.try_into().ok()?)),
                raw.get(65..)?,
            ),
            _ => return None,
        };
        let amount = u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?);
        let salt: [u8; 16] = rest.get(8..24)?.try_into().ok()?;
        let memo = std::str::from_utf8(rest.get(24..)?).ok()?.to_owned();
        (amount > 0 && memo.len() <= 48).then_some(Self {
            burner,
            asset_id,
            amount,
            memo,
            salt,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burn_receipt_signature_verifies() {
        let (b_addr, b_pk, burn_id, b_sig) = sign_burn_receipt(
            &crate::TEST_CHAIN,
            &[0x44; 32],
            None,
            2_000_000,
            "Community Burn #1",
            [1u8; 16],
        )
        .unwrap();
        let burn_msg = burn_receipt_signing_digest(
            &crate::TEST_CHAIN,
            &burn_id,
            Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        );
        assert!(crate::held_payments::verify_gift_or_burn_sig(&b_pk, &b_addr, &burn_msg, &b_sig));
    }

    #[test]
    fn burn_receipt_round_trips_and_recomputes_the_id() {
        let (burner, _, burn_id, _) = sign_burn_receipt(
            &crate::TEST_CHAIN,
            &[0x44; 32],
            None,
            2_000_000,
            "for the commons",
            [9u8; 16],
        )
        .unwrap();
        let r = BurnReceipt {
            burner,
            asset_id: None,
            amount: 2_000_000,
            memo: "for the commons".into(),
            salt: [9u8; 16],
        };
        assert_eq!(r.burn_id(), burn_id);
        assert_eq!(BurnReceipt::from_uri(&r.to_uri()), Some(r.clone()));

        let token = BurnReceipt {
            asset_id: Some(Hash32([7u8; 32])),
            memo: String::new(),
            ..r.clone()
        };
        let back = BurnReceipt::from_uri(&token.to_uri()).unwrap();
        assert_eq!(back, token);
        assert_ne!(back.burn_id(), r.burn_id(), "the token is part of the id");

        // Changing any field gives a different id, so a doctored receipt doesn't match the chain.
        let doctored = BurnReceipt {
            amount: 3_000_000,
            ..r.clone()
        };
        assert_ne!(doctored.burn_id(), burn_id);
        assert!(BurnReceipt::from_uri("xcrburn1_zz").is_none());
        assert!(BurnReceipt::from_uri(&r.to_uri()[..40]).is_none());
    }
}
