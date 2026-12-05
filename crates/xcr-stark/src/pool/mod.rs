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

//! **Quantum-safe shielded pool: keys, notes, the note tree and viewing keys**
//! (`docs/QUANTUM_READINESS.md` §6.7, stage 4). The spend proof itself is in [`crate::pool_air`].
//!
//! Everything is built from RPO (inside proofs), SHA-256 and SHAKE256 (outside proofs) and
//! ML-KEM-768 (note encryption). There are no elliptic curves anywhere.
//!
//! **Keys** (all derived from one 32-byte wallet seed):
//! - `ask`, the *spend secret* (4 field elements). Only `ak = H(ask)` enters the address, and a
//!   spend proves knowledge of `ask` in zero knowledge: there is no public key to reveal, so
//!   spends stay unlinkable.
//! - `nk`, the *nullifier key*: marks this wallet's notes as spent.
//! - An ML-KEM-768 key pair for receiving encrypted notes.
//!
//! **Address:** `owner = H(ak, H(nk))` plus the ML-KEM encapsulation key.
//!
//! **Note:** a value `v < 2^60` sent to `owner` with secret randomness `r` (3 field elements).
//! Its commitment `cm = H(owner, v, r)` is a leaf of the pool's append-only RPO Merkle tree.
//! Spending reveals the nullifier `nf = H(cm, nk; position)` and nothing else about the note.
//!
//! **Viewing keys:**
//! - [`IncomingViewingKey`] (`owner` and the ML-KEM decryption key) finds and decrypts every
//!   note sent to the wallet.
//! - [`FullViewingKey`] adds `nk`, so it also recognises the wallet's own spends, which is
//!   enough to audit the full balance and history.
//! - Neither can spend: that needs `ask`, which no viewing key contains (it isn't even
//!   derivable from `ak`, since RPO is one way).

use std::hint::black_box;

use xcr_crypto::domain_hash;

use crate::field::{Fp, P};

#[cfg(test)]
use crate::rpo::Digest;

#[inline]
pub(super) fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    black_box(acc) == 0
}

#[inline]
pub(crate) fn zeroize_fp4(arr: &mut [Fp; 4]) {
    arr.fill(Fp::ZERO);
    black_box(arr);
}

#[inline]
pub(super) fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
}

pub(super) fn fp4_from(tag: &str, seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut i = 0;
    while i < 4 {
        let h = domain_hash(tag, &[seed, &counter.to_le_bytes()]);
        counter += 1;
        for chunk in h.0.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*chunk);
            if v < P && i < 4 {
                out[i] = Fp::new(v);
                i += 1;
            }
        }
    }
    out
}

mod keys;
mod note_tree;
mod notes;
mod viewing_keys;

pub use keys::{
    AK_DOMAIN, LEGACY_SWEEP_KEY_PREFIX, LK_DOMAIN, LegacySweepKey, NKC_DOMAIN, OWNER_DOMAIN,
    ShieldedAddress, SpendingKey, compute_legacy_pool_commitment, legacy_auth_key,
    nullifier_key_commitment, owner_of, spend_auth_key,
};
pub use note_tree::{
    MAX_NOTE_ERA, MultiEraNoteForest, NoteFrontier, NoteTree, TREE_DEPTH, anchor_key,
    root_from_path,
};
pub use notes::{
    CM_DOMAIN, EncryptedNote, MAX_MEMO_BYTES, MAX_NOTE_VALUE, NF_DOMAIN, Note, VALUE_BITS,
    create_note, digest_bytes, digest_from_bytes, global_position, note_commitment, note_view_tag,
    nullifier, nullifier_domain, nullifier_in_era,
};
pub use viewing_keys::{FullViewingKey, IncomingViewingKey};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_reach_their_recipient_only() {
        let alice = SpendingKey::from_seed(&[1; 32]);
        let bob = SpendingKey::from_seed(&[2; 32]);
        let (note, enc) = create_note(&bob.address(), 1234, b"lunch", &[9; 32]).unwrap();
        let ivk = bob.incoming_viewing_key();
        assert_eq!(ivk.decrypt(&enc), Some(note.clone()));
        assert_eq!(alice.incoming_viewing_key().decrypt(&enc), None);

        // Viewing keys survive export, and the full key recognises the wallet's own spends.
        let ivk2 = IncomingViewingKey::from_bytes(&ivk.to_bytes()).unwrap();
        assert_eq!(ivk2.decrypt(&enc), Some(note.clone()));
        let fvk = FullViewingKey::from_bytes(&bob.full_viewing_key().to_bytes()).unwrap();
        let nf = nullifier(&note.commitment(), &bob.nk, 7);
        assert!(fvk.is_own_spend(&note, 7, &nf));
        assert!(!fvk.is_own_spend(&note, 8, &nf));
        assert!(!alice.full_viewing_key().is_own_spend(&note, 7, &nf));

        // Tampering with the ciphertext or the commitment is detected.
        let mut bad = enc.clone();
        bad.payload[0] ^= 1;
        assert_eq!(ivk.decrypt(&bad), None);
        let mut bad = enc.clone();
        bad.cm[0] += Fp::ONE;
        assert_eq!(ivk.decrypt(&bad), None);
        assert!(create_note(&bob.address(), MAX_NOTE_VALUE + 1, b"", &[1; 32]).is_none());
    }

    #[test]
    fn tree_paths_lead_to_the_root() {
        let mut tree = NoteTree::new();
        let empty_root = tree.root();
        let cms: Vec<Digest> = (0..5u64).map(|i| [Fp::new(i + 1); 4]).collect();
        for cm in &cms {
            tree.append(*cm);
        }
        assert_ne!(tree.root(), empty_root);
        for (i, cm) in cms.iter().enumerate() {
            let path = tree.path(i as u32).unwrap();
            assert_eq!(path.len(), TREE_DEPTH);
            assert_eq!(root_from_path(cm, i as u32, &path), tree.root());
            assert_ne!(root_from_path(cm, i as u32 ^ 1, &path), tree.root());
        }
        assert!(tree.path(5).is_none());
    }
}

#[cfg(test)]
mod frontier_tests {
    use super::*;

    #[test]
    fn the_frontier_matches_the_full_tree() {
        let mut tree = NoteTree::new();
        let mut frontier = NoteFrontier::default();
        assert_eq!(frontier.root(), tree.root());
        for i in 0..40u64 {
            let leaf = [Fp::new(i * 3 + 1), Fp::new(i), Fp::new(7), Fp::new(9)];
            assert_eq!(frontier.append(leaf), Some(tree.append(leaf)));
            assert_eq!(frontier.root(), tree.root(), "after {} leaves", i + 1);
            assert_eq!(
                NoteFrontier::from_bytes(&frontier.to_bytes()),
                Some(frontier.clone())
            );
        }

        // Multi-era forest (#17) preserves historical era roots across rollovers:
        let mut forest = MultiEraNoteForest::new();
        let (era0, pos0) = forest.append([Fp::new(42); 4]).unwrap();
        assert_eq!((era0, pos0), (0, 0));
        let root_era0 = forest.active_frontier.root();
        let (era1, _) = forest.rollover_era().unwrap();
        assert_eq!(era1, 1);
        let (era1_b, pos1) = forest.append([Fp::new(99); 4]).unwrap();
        assert_eq!((era1_b, pos1), (1, 0));
        assert!(forest.accepts_root(&root_era0));
        assert!(forest.accepts_root(&forest.active_frontier.root()));
    }
}
