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

//! **The shielded pool's spend circuit** (`docs/QUANTUM_READINESS.md` §6.7, stage 4).
//!
//! One STARK proves, for up to two input notes and two output notes, in zero knowledge:
//!
//! 1. **Authority:** the spender knows `ask` and `nk` with `owner = H(H(ask), H(nk))`, the
//!    owner of each input note.
//! 2. **Membership:** each input commitment `cm = H(owner, v, r)` is a leaf of the note tree
//!    with the public `root`, at a secret position.
//! 3. **Nullifiers:** each public nullifier is `H(cm, nk; position)` for that note.
//! 4. **Outputs:** each public output commitment is `H(owner', v', r')`, with `v' < 2^60`.
//! 5. **Balance:** `sum(inputs) - sum(outputs) = value_balance` (public: positive leaves the
//!    pool as fee or withdrawal, negative enters it as a deposit).
//!
//! The statement includes a 32-byte `binding` (the hash of the rest of the transaction), which
//! the Fiat-Shamir transcript absorbs. The proof is therefore also the spend authorization: it
//! can't be moved to another transaction without knowing `ask`, and no public key is revealed.
//!
//! **Layout.** Columns 0-11 are the RPO state, one permutation per 8 rows ([`crate::rpo_air`]).
//! Between permutations, public selector columns choose how the next permutation's input is
//! wired. The extra columns are:
//! - `NK`: the current input's nullifier key, held across its permutations.
//! - `CMR`: a register that holds `ak`, then `cm`.
//! - `POS`: the leaf position, built from the path bits.
//! - `BIT`: the Merkle direction bit for each path permutation.
//! - `ACC`: the running value balance.
//! - `RC` and `RB`: a 60-row bit decomposition (range check) after each output.
//!
//! The permutation schedule per input is `H(ask)`, `H(nk)`, owner, commitment, 32 path steps
//! and the nullifier. Each output is one commitment.

pub(super) use crate::air::{Air, Boundary};
pub(super) use crate::field::{FieldElement, Fp};
use crate::pool::{NF_DOMAIN, global_position, nullifier_domain};
pub(super) use crate::pool::{
    CM_DOMAIN, MAX_NOTE_ERA, MAX_NOTE_VALUE, NKC_DOMAIN, Note, OWNER_DOMAIN, TREE_DEPTH,
    VALUE_BITS, digest_bytes, nullifier_in_era, nullifier_key_commitment, owner_of,
};
pub(super) use crate::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
pub(super) use crate::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
pub(super) use crate::{StarkError, StarkParams, StarkProof, VerifyError};

pub(super) const NK: usize = 12;
pub(super) const CMR: usize = 16;
pub(super) const POS: usize = 20;
pub(super) const BIT: usize = 21;
pub(super) const ACC: usize = 22;
pub(super) const RC: usize = 23;
pub(super) const RB: usize = 24;
pub(super) const WIDTH: usize = 25;

/// Selector columns (after the 25 round columns), each a full-schedule periodic column.
pub(super) const K_AK: usize = 25;
pub(super) const K_NKC: usize = 26;
pub(super) const K_OWNER: usize = 27;
pub(super) const K_CM: usize = 28;
pub(super) const K_PATH: usize = 29;
pub(super) const LVL: usize = 30;
pub(super) const K_NF: usize = 31;
pub(super) const K_OUT: usize = 32;
pub(super) const LOAD_CMR: usize = 33;
pub(super) const RC_WIN: usize = 34;
pub(super) const RC_END: usize = 35;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Dummy,
    Out(usize),
    Ak(usize),
    Nkc(usize),
    Owner(usize),
    Cm(usize),
    Path(usize, usize),
    Nf(usize),
}

pub(super) fn schedule(inputs: usize, outputs: usize) -> Vec<Kind> {
    let mut s = vec![Kind::Dummy];
    let mut last_out = 0;
    for i in 0..inputs.max(outputs) {
        if i < outputs {
            // Keep range-check windows apart (outputs are adjacent when there are no inputs).
            while i > 0 && CYCLE * (s.len() - last_out) <= VALUE_BITS + 1 {
                s.push(Kind::Dummy);
            }
            last_out = s.len();
            s.push(Kind::Out(i));
        }
        if i < inputs {
            s.extend([Kind::Ak(i), Kind::Nkc(i), Kind::Owner(i), Kind::Cm(i)]);
            s.extend((0..TREE_DEPTH).map(|l| Kind::Path(i, l)));
            s.push(Kind::Nf(i));
        }
    }
    // Every range check needs VALUE_BITS + 2 rows after its output starts.
    while CYCLE * s.len() < CYCLE * last_out + VALUE_BITS + 2 {
        s.push(Kind::Dummy);
    }
    s
}

pub(super) fn konst<E: FieldElement>(v: u64) -> E {
    E::from(Fp::new(v))
}

/// The nullifier domain of index 0 in note-tree era `era`: `NF_DOMAIN + era * 2^32`. The `POS`
/// register adds the in-era index from the path bits. `NF_DOMAIN` itself in era 0.
pub(super) fn nf_base(era: u32) -> Fp {
    nullifier_domain(global_position(era.min(MAX_NOTE_ERA), 0)).unwrap_or(Fp::new(NF_DOMAIN))
}

/// Appends the era to a statement's public inputs, only when it is not 0: era-0 public inputs
/// (and so era-0 proofs) are byte-identical to those from before eras existed. The encoding stays
/// injective because every statement's other inputs have a length fixed by its leading counts.
pub(super) fn push_era(v: &mut Vec<u8>, era: u32) {
    if era != 0 {
        v.extend_from_slice(&era.to_le_bytes());
    }
}

mod spend;
mod legacy_sweep;

pub use spend::{
    SpendAir, SpendInput, SpendStatement, prove_spend, prove_spend_in_era, spend_trace,
    spend_trace_in_era, verify_spend,
};
pub use legacy_sweep::{
    LegacySweepAir, LegacySweepInput, LegacySweepStatement, prove_legacy_sweep,
    prove_legacy_sweep_in_era, verify_legacy_sweep,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// XCR-21: every shape of spend and legacy-sweep proof the pool accepts has at least 100
    /// bits of *proven* soundness under the consensus parameters.
    #[test]
    fn every_pool_statement_shape_has_100_proven_bits() {
        let d = |t: u64| [Fp::new(t), Fp::ZERO, Fp::ZERO, Fp::ZERO];
        for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let air = SpendAir::new(SpendStatement {
                root: d(1),
                era: 0,
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: (0..o).map(|k| d(20 + k as u64)).collect(),
                value_balance: 0,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "spend {i}x{o}: {r:?}");
        }
        for i in 1..=2 {
            let air = LegacySweepAir::new(LegacySweepStatement {
                root: d(1),
                era: 0,
                owner: d(2),
                lk: d(3),
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: vec![d(20)],
                value_balance: 1,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "legacy sweep {i}: {r:?}");
        }
    }

    #[test]
    fn schedules_leave_room_for_every_range_check() {
        for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let s = schedule(i, o);
            let last_out = s.iter().rposition(|k| matches!(k, Kind::Out(_))).unwrap();
            assert!(CYCLE * s.len() >= CYCLE * last_out + VALUE_BITS + 2);
            // Range windows never overlap another output.
            let outs: Vec<usize> = s
                .iter()
                .enumerate()
                .filter(|(_, k)| matches!(k, Kind::Out(_)))
                .map(|(c, _)| c)
                .collect();
            assert!(
                outs.windows(2)
                    .all(|w| CYCLE * (w[1] - w[0]) > VALUE_BITS + 1)
            );
        }
    }
}
