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

//! Note commitments, nullifiers, and note encryption.

use xcr_crypto::{ML_KEM_768, Shake256, domain_hash};

use crate::field::Fp;
use crate::rpo::{self, Digest};

use super::keys::ShieldedAddress;
use super::note_tree::MAX_NOTE_ERA;
use super::{fp4_from, zeroize_bytes};

pub const CM_DOMAIN: u64 = 4;

/// Nullifiers use `NF_DOMAIN + position`, where `position` is the note's global position
/// ([`global_position`]). Every other domain tag is below `2^32`, so none can equal a nullifier's.
pub const NF_DOMAIN: u64 = 1 << 32;

/// Note values must be below `2^VALUE_BITS` (checked in every output).
pub const VALUE_BITS: usize = 60;
pub const MAX_NOTE_VALUE: u64 = (1 << VALUE_BITS) - 1;
/// Longest memo carried in an encrypted note.
pub const MAX_MEMO_BYTES: usize = 512;

/// `cm = H(owner, [v, r0, r1, r2])`.
pub fn note_commitment(owner: &Digest, value: u64, r: &[Fp; 3]) -> Digest {
    rpo::merge_in_domain(
        owner,
        &[Fp::new(value), r[0], r[1], r[2]],
        Fp::new(CM_DOMAIN),
    )
}

/// A note's position across all note-tree eras: `era * 2^32 + index`. Each era holds exactly
/// `2^32` notes before the next begins, so this is also the note's index in the pool's
/// append-only note list. Era 0 positions equal their in-tree index, so nothing from before
/// eras existed changes (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
pub const fn global_position(era: u32, index: u32) -> u64 {
    ((era as u64) << 32) | index as u64
}

/// The nullifier domain of the note at `global` position: `NF_DOMAIN + global`. Distinct for
/// every position up to era [`MAX_NOTE_ERA`]; `None` beyond it.
pub fn nullifier_domain(global: u64) -> Option<Fp> {
    let era = u32::try_from(global >> 32).ok()?;
    (era <= MAX_NOTE_ERA).then(|| Fp::new(NF_DOMAIN + global))
}

/// `nf = H(cm, nk)` in the domain of the note's tree position (in era 0), so equal commitments
/// at two positions are two separately spendable notes. See [`nullifier_in_era`].
pub fn nullifier(cm: &Digest, nk: &[Fp; 4], position: u32) -> Digest {
    nullifier_in_era(cm, nk, 0, position)
}

/// `nf = H(cm, nk; NF_DOMAIN + global_position(era, index))`: equal commitments at the same
/// index of two eras are two separately spendable notes with different nullifiers.
///
/// # Panics
/// If `era > MAX_NOTE_ERA` (the pool never creates such an era).
pub fn nullifier_in_era(cm: &Digest, nk: &[Fp; 4], era: u32, index: u32) -> Digest {
    let domain = nullifier_domain(global_position(era, index)).expect("note era out of range");
    rpo::merge_in_domain(cm, nk, domain)
}

/// A note's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub r: [Fp; 3],
    pub memo: Vec<u8>,
}

impl Note {
    pub fn commitment(&self) -> Digest {
        note_commitment(&self.owner, self.value, &self.r)
    }
}

/// A note as published on chain: its commitment and its contents encrypted to the recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    pub cm: Digest,
    pub kem_ciphertext: Vec<u8>,
    pub payload: Vec<u8>,
    pub mac: [u8; 32],
}

/// Creates a note of `value` for `to` and encrypts it. `entropy` must be fresh secret
/// randomness (it picks the note randomness and the ML-KEM encapsulation).
pub fn create_note(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    if value > MAX_NOTE_VALUE || memo.len() > MAX_MEMO_BYTES {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note {
        owner: to.owner,
        value,
        r: [rs[0], rs[1], rs[2]],
        memo: memo.to_vec(),
    };
    let mut m = domain_hash("XCR.POOL.NOTE.KEM.V1", &[entropy]).0;
    let res = ML_KEM_768.encapsulate_internal(&to.kem_ek, &m);
    zeroize_bytes(&mut m);
    let (mut ss, kem_ciphertext) = res.ok()?;
    let mut plain = Vec::with_capacity(32 + memo.len());
    plain.extend_from_slice(&value.to_le_bytes());
    for x in &note.r {
        plain.extend_from_slice(&x.value().to_le_bytes());
    }
    plain.extend_from_slice(memo);
    let cm = note.commitment();
    let payload = xor_keystream(&ss, &plain);
    zeroize_bytes(&mut plain);
    let mac = mac(&ss, &cm, &payload);
    zeroize_bytes(&mut ss);
    Some((
        note,
        EncryptedNote {
            cm,
            kem_ciphertext,
            payload,
            mac,
        },
    ))
}

pub(super) fn xor_keystream(ss: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut x = Shake256::new();
    x.update(b"XCR.POOL.NOTE.ENC.V1").update(ss);
    let mut ks = vec![0u8; data.len()];
    x.finalize_xof().squeeze(&mut ks);
    data.iter().zip(ks).map(|(a, b)| a ^ b).collect()
}

pub(super) fn mac(ss: &[u8; 32], cm: &Digest, payload: &[u8]) -> [u8; 32] {
    domain_hash("XCR.POOL.NOTE.MAC.V1", &[ss, &digest_bytes(cm), payload]).0
}

pub fn digest_bytes(d: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<8>().0.iter_mut().zip(d) {
        c.copy_from_slice(&x.value().to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(b: &[u8]) -> Option<[Fp; 4]> {
    if b.len() != 32 {
        return None;
    }
    let mut out = [Fp::ZERO; 4];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = Fp::from_canonical(u64::from_le_bytes(*c))?;
    }
    Some(out)
}

/// Derives a 1-byte encrypted view tag (`0..=255`) from the `ML-KEM-768` shared secret `ss`
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #17), letting scanning wallets skip `99.6%` (`255/256`) of
/// non-matching note AEAD decryptions and MAC checks across multi-decade histories.
#[inline]
pub fn note_view_tag(ss: &[u8; 32]) -> u8 {
    domain_hash("XCR.POOL.NOTE.VIEWTAG.V1", &[ss]).0[0]
}
