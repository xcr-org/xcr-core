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

//! Spend authorization keys, legacy sweep keys, and shielded addresses.

use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey, domain_hash};

use crate::field::Fp;
use crate::rpo::{self, Digest};

use super::notes::{digest_bytes, digest_from_bytes};
use super::viewing_keys::{FullViewingKey, IncomingViewingKey};
use super::{ct_eq_slice, fp4_from, zeroize_bytes, zeroize_fp4};

/// Domain tags (second capacity element) separating each use of RPO.
pub const AK_DOMAIN: u64 = 1;
pub const NKC_DOMAIN: u64 = 2;
pub const OWNER_DOMAIN: u64 = 3;
pub const LK_DOMAIN: u64 = 5;

pub fn spend_auth_key(ask: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(ask, Fp::new(AK_DOMAIN))
}

pub fn legacy_auth_key(lsk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(lsk, Fp::new(LK_DOMAIN))
}

/// Computes the 32-byte SHA-256 commitment stored in an account's on-chain `LegacySplitPolicy`
/// binding its shielded pool `owner` digest and `lk = H_LK(lsk)` without revealing either on-chain
/// while the owner is alive.
pub fn compute_legacy_pool_commitment(owner: &Digest, lk: &Digest) -> xcr_types::Hash32 {
    domain_hash(
        "XCR.LEGACY.POOL_OWNER.V1",
        &[&digest_bytes(owner), &digest_bytes(lk)],
    )
}

pub fn nullifier_key_commitment(nk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(nk, Fp::new(NKC_DOMAIN))
}

pub fn owner_of(ak: &Digest, nk_commitment: &Digest) -> Digest {
    rpo::merge_in_domain(ak, nk_commitment, Fp::new(OWNER_DOMAIN))
}

/// A wallet's pool keys.
pub struct SpendingKey {
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
    kem_ek: Vec<u8>,
    kem_dk: MlKemDecapsulationKey,
}

/// Restricted Estate / Legacy Executor key (`xcrlegacy1_`): can scan the wallet's notes and build
/// **Branch-B (`LegacySweepAir`)** proofs *only*, which consensus rejects while the owner is alive
/// and forces 100% into the owner's finalized `LegacySplitPolicy` percentage router after death.
/// Contains **no `ask`**, so it can never forge an ordinary Branch-A spend.
pub struct LegacySweepKey {
    pub fvk: FullViewingKey,
    pub ak: Digest,
    pub lsk: [Fp; 4],
    pub kem_ek: Vec<u8>,
}

/// Where to send pool notes: the owner digest and an ML-KEM-768 encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedAddress {
    pub owner: Digest,
    pub kem_ek: Vec<u8>,
}

impl Drop for SpendingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ask);
        zeroize_fp4(&mut self.nk);
        zeroize_fp4(&mut self.lsk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl Drop for LegacySweepKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ak);
        zeroize_fp4(&mut self.lsk);
        zeroize_fp4(&mut self.fvk.nk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl SpendingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ask = fp4_from("XCR.POOL.ASK.V1", seed);
        let nk = fp4_from("XCR.POOL.NK.V1", seed);
        let lsk = fp4_from("XCR.POOL.LEGACY_SK.V1", seed);
        let mut d = domain_hash("XCR.POOL.KEM.D.V1", &[seed]).0;
        let mut z = domain_hash("XCR.POOL.KEM.Z.V1", &[seed]).0;
        let (kem_ek, kem_dk) = ML_KEM_768.keygen_internal(&d, &z);
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        Self {
            ask,
            nk,
            lsk,
            kem_ek,
            kem_dk,
        }
    }

    pub fn owner(&self) -> Digest {
        owner_of(
            &spend_auth_key(&self.ask),
            &nullifier_key_commitment(&self.nk),
        )
    }

    pub fn legacy_lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn legacy_pool_commitment(&self) -> xcr_types::Hash32 {
        compute_legacy_pool_commitment(&self.owner(), &self.legacy_lk())
    }

    /// Exports the restricted [`LegacySweepKey`] (contains no `ask` spend secret).
    pub fn legacy_sweep_key(&self) -> LegacySweepKey {
        LegacySweepKey {
            fvk: self.full_viewing_key(),
            ak: spend_auth_key(&self.ask),
            lsk: self.lsk,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.owner(),
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        IncomingViewingKey {
            owner: self.owner(),
            kem_dk: MlKemDecapsulationKey::from_bytes(self.kem_dk.as_bytes()),
        }
    }

    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            incoming: self.incoming_viewing_key(),
            nk: self.nk,
        }
    }
}

pub const LEGACY_SWEEP_KEY_PREFIX: &str = "xcrlegacy1_";

impl LegacySweepKey {
    pub fn lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn pool_commitment(&self) -> xcr_types::Hash32 {
        compute_legacy_pool_commitment(&self.fvk.incoming.owner, &self.lk())
    }

    pub fn dummy_address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.fvk.incoming.owner,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let fvk_bytes = self.fvk.to_bytes();
        let mut out = Vec::with_capacity(fvk_bytes.len() + 64 + self.kem_ek.len());
        out.extend_from_slice(&fvk_bytes);
        out.extend_from_slice(&digest_bytes(&self.ak));
        out.extend_from_slice(&digest_bytes(&self.lsk));
        out.extend_from_slice(&self.kem_ek);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let fvk_len = 32 + ML_KEM_768.decapsulation_key_bytes + 32;
        let ek_len = ML_KEM_768.encapsulation_key_bytes;
        if bytes.len() != fvk_len + 64 + ek_len {
            return None;
        }
        let fvk = FullViewingKey::from_bytes(&bytes[..fvk_len])?;
        let ak = digest_from_bytes(&bytes[fvk_len..fvk_len + 32])?;
        let lsk = digest_from_bytes(&bytes[fvk_len + 32..fvk_len + 64])?;
        let kem_ek = bytes[fvk_len + 64..].to_vec();
        if !ML_KEM_768.check_encapsulation_key(&kem_ek) {
            return None;
        }
        let derived_owner = owner_of(&ak, &nullifier_key_commitment(&fvk.nk));
        if !ct_eq_slice(
            &digest_bytes(&derived_owner),
            &digest_bytes(&fvk.incoming.owner),
        ) {
            return None;
        }
        Some(Self {
            fvk,
            ak,
            lsk,
            kem_ek,
        })
    }

    pub fn to_uri(&self) -> String {
        format!(
            "{LEGACY_SWEEP_KEY_PREFIX}{}",
            xcr_types::hex_encode(&self.to_bytes())
        )
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex = uri.trim().strip_prefix(LEGACY_SWEEP_KEY_PREFIX)?;
        let raw = xcr_types::decode_hex_vec(hex)?;
        Self::from_bytes(&raw)
    }
}
