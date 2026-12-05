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
//! **Bundles.**
//!
//! A composable `Bundle` with post-condition guards. Bundles `2..=16` heterogeneous actions
//! (`TransferXcr`, `TransferAsset`, `BuyToken`, `SellToken`) into one all-or-nothing frame
//! guarded by caller-signed `max_xcr_debit` and `min_asset_out` assertions.
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
/// Single step inside an all-or-nothing composable `Bundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleOp {
    TransferXcr {
        to: Address,
        amount: Amount,
    },
    TransferAsset {
        asset_id: Hash32,
        to: Address,
        units: u64,
    },
    BuyToken {
        asset_id: Hash32,
        units: u64,
        max_price_bits: u64,
    },
    SellToken {
        asset_id: Hash32,
        units: u64,
        min_price_bits: u64,
    },
}

impl BundleOp {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::TransferXcr { to, amount } => {
                out.push(1);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                out.push(2);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
            }
            Self::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                out.push(3);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&max_price_bits.to_le_bytes());
            }
            Self::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                out.push(4);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&min_price_bits.to_le_bytes());
            }
        }
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => {
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let amt = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::TransferXcr {
                    to,
                    amount: Amount::from_bits(amt),
                })
            }
            2 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                })
            }
            3 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: mp,
                })
            }
            4 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: mp,
                })
            }
            _ => None,
        }
    }
}

pub fn encode_bundle_ops(ops: &[BundleOp]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ops.len() * 48);
    out.push(ops.len() as u8);
    for op in ops {
        op.encode_into(&mut out);
    }
    out
}

pub fn decode_bundle_ops(bytes: &[u8]) -> Option<Vec<BundleOp>> {
    let count = *bytes.first()? as usize;
    if !(1..=16).contains(&count) {
        return None;
    }
    let mut pos = 1usize;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        ops.push(BundleOp::decode_at(bytes, &mut pos)?);
    }
    (pos == bytes.len()).then_some(ops)
}

pub fn bundle_digest(
    chain: &ChainDomain,
    sender: &Address,
    ops_bytes: &[u8],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.BUNDLE.V2",
        chain,
        &[
            sender.as_bytes(),
            ops_bytes,
            &max_xcr_debit.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub type SignedBundle = (Address, PublicKey, Vec<u8>, Hash32, Vec<u8>);

pub fn sign_bundle(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedBundle, &'static str> {
    if ops.is_empty() || ops.len() > 16 {
        return Err("Bundle requires 1..=16 operations");
    }
    let ops_bytes = encode_bundle_ops(ops);
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let batch_id = bundle_digest(chain, &sender, &ops_bytes, max_xcr_debit, fee, &salt);
    let sig65 = crate::keys::sign_self_contained(&mut kp, batch_id.as_bytes());
    Ok((sender, kp.public_key(), ops_bytes, batch_id, sig65))
}
/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `sender` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_bundle_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_bundle_sig(
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_bundle_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        sender,
        digest,
        sig65,
    )
}

/// [`verify_bundle_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `sender` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_bundle_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, sender, pubkey, digest, sig65)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_codec_roundtrip() {
        let r1 = Address::from_bytes([0x10; 32]);
        let r2 = Address::from_bytes([0x20; 32]);
        let ops = vec![
            BundleOp::TransferXcr {
                to: r1,
                amount: Amount::from_credits(1).unwrap(),
            },
            BundleOp::TransferAsset {
                asset_id: Hash32::from_bytes([0xAA; 32]),
                to: r2,
                units: 25,
            },
        ];
        let (bsnd, bpk, raw, bid, bsig) = sign_bundle(
            &crate::TEST_CHAIN,
            &[0x42; 32],
            &ops,
            Amount::from_credits(2).unwrap(),
            Amount::from_bits(500),
            [5u8; 16],
        )
        .unwrap();
        assert_eq!(decode_bundle_ops(&raw).unwrap(), ops);
        assert!(verify_bundle_sig(&bpk, &bsnd, &bid, &bsig));
    }
}
