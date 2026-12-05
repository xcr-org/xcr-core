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

//! Incoming and full viewing keys for shielded notes.

use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey};

use crate::field::Fp;
use crate::rpo::Digest;

use super::note_tree::MAX_NOTE_ERA;
use super::notes::{
    EncryptedNote, MAX_NOTE_VALUE, Note, digest_bytes, digest_from_bytes, mac, nullifier_in_era,
    xor_keystream,
};
use super::{ct_eq_slice, zeroize_bytes, zeroize_fp4};

/// Finds and decrypts incoming notes; cannot see spends or spend.
pub struct IncomingViewingKey {
    pub owner: Digest,
    pub(super) kem_dk: MlKemDecapsulationKey,
}

/// Incoming notes and the wallet's own spends; cannot spend.
pub struct FullViewingKey {
    pub incoming: IncomingViewingKey,
    pub nk: [Fp; 4],
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.nk);
    }
}

impl IncomingViewingKey {
    /// `xcrivk1_<hex: owner (32) ‖ ML-KEM decapsulation key>`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = digest_bytes(&self.owner).to_vec();
        out.extend_from_slice(self.kem_dk.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + ML_KEM_768.decapsulation_key_bytes {
            return None;
        }
        let owner = digest_from_bytes(&bytes[..32])?;
        let dk = &bytes[32..];
        ML_KEM_768.check_decapsulation_key(dk).then(|| Self {
            owner,
            kem_dk: MlKemDecapsulationKey::from_bytes(dk),
        })
    }

    /// Decrypts `out` if it was sent to this key (and its commitment matches the contents).
    pub fn decrypt(&self, out: &EncryptedNote) -> Option<Note> {
        let mut ss = ML_KEM_768
            .decapsulate(&self.kem_dk, &out.kem_ciphertext)
            .ok()?;
        let expected_mac = mac(&ss, &out.cm, &out.payload);
        if !ct_eq_slice(&expected_mac, &out.mac) {
            zeroize_bytes(&mut ss);
            return None;
        }
        let plain = xor_keystream(&ss, &out.payload);
        zeroize_bytes(&mut ss);
        if plain.len() < 32 {
            return None;
        }
        let value = u64::from_le_bytes(plain[..8].try_into().ok()?);
        let r = [
            Fp::from_canonical(u64::from_le_bytes(plain[8..16].try_into().ok()?))?,
            Fp::from_canonical(u64::from_le_bytes(plain[16..24].try_into().ok()?))?,
            Fp::from_canonical(u64::from_le_bytes(plain[24..32].try_into().ok()?))?,
        ];
        let note = Note {
            owner: self.owner,
            value,
            r,
            memo: plain[32..].to_vec(),
        };
        let cm_ok = ct_eq_slice(&digest_bytes(&note.commitment()), &digest_bytes(&out.cm));
        (value <= MAX_NOTE_VALUE && cm_ok).then_some(note)
    }
}

impl FullViewingKey {
    /// `true` if `nf` spends this wallet's note `note` at `position` (in era 0).
    pub fn is_own_spend(&self, note: &Note, position: u32, nf: &Digest) -> bool {
        self.is_own_spend_in_era(note, 0, position, nf)
    }

    /// `true` if `nf` spends this wallet's note `note` at `index` of note-tree era `era`.
    pub fn is_own_spend_in_era(&self, note: &Note, era: u32, index: u32, nf: &Digest) -> bool {
        if era > MAX_NOTE_ERA {
            return false;
        }
        let owner_ok = ct_eq_slice(
            &digest_bytes(&note.owner),
            &digest_bytes(&self.incoming.owner),
        );
        let expected_nf = nullifier_in_era(&note.commitment(), &self.nk, era, index);
        let nf_ok = ct_eq_slice(&digest_bytes(&expected_nf), &digest_bytes(nf));
        owner_ok && nf_ok
    }

    /// `xcrfvk1_`: the incoming viewing key followed by `nk` (32 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.incoming.to_bytes();
        out.extend_from_slice(&digest_bytes(&self.nk));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let split = bytes.len().checked_sub(32)?;
        let incoming = IncomingViewingKey::from_bytes(&bytes[..split])?;
        let nk = digest_from_bytes(&bytes[split..])?;
        Some(Self { incoming, nk })
    }
}
