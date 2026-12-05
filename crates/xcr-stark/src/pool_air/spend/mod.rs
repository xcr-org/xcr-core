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

//! The spend statement, the circuit, and the check every node runs.

use crate::pool::{AK_DOMAIN, spend_auth_key};
use super::{
    ACC, Air, BIT, Boundary, CAPACITY_START, CM_DOMAIN, CMR, CYCLE, Digest, FieldElement, Fp, K_AK,
    K_CM, K_NF, K_NKC, K_OUT, K_OWNER, K_PATH, Kind, LOAD_CMR, LVL, MAX_NOTE_ERA, MAX_NOTE_VALUE,
    NK, NKC_DOMAIN, NUM_ROUNDS, Note, OWNER_DOMAIN, POS, RB, RC, RC_END, RC_WIN, STATE_WIDTH,
    StarkError, StarkParams, StarkProof, TREE_DEPTH, VALUE_BITS, VerifyError, WIDTH, digest_bytes,
    konst, nf_base, nullifier_in_era, nullifier_key_commitment, owner_of, push_era,
    round_constraints, round_periodic_columns, rpo, schedule,
};

#[cfg(test)]
use super::NF_DOMAIN;

/// The public statement of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to. Every input sits in it, and each nullifier is scoped
    /// by the input's global position `era * 2^32 + index`. Era 0 adds nothing to the public
    /// inputs, so era-0 statements and proofs are unchanged.
    pub era: u32,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    /// `sum(inputs) - sum(outputs)`.
    pub value_balance: i64,
    /// Hash of the rest of the transaction (fee, recipients of public value, ciphertexts...).
    pub binding: [u8; 32],
}

pub struct SpendAir {
    pub(super) statement: SpendStatement,
    sched: Vec<Kind>,
}

impl SpendAir {
    /// `None` unless 0-2 inputs (0 for a pure deposit), 1-2 outputs and distinct nullifiers.
    pub fn new(statement: SpendStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if i > 2
            || !(1..=2).contains(&o)
            || statement.value_balance.unsigned_abs() > 4 * MAX_NOTE_VALUE
            || (i == 2 && statement.nullifiers[0] == statement.nullifiers[1])
            || statement.era > MAX_NOTE_ERA
        {
            return None;
        }
        Some(Self {
            sched: schedule(i, o),
            statement,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }

    fn balance(&self) -> Fp {
        let b = self.statement.value_balance;
        if b >= 0 {
            Fp::new(b as u64)
        } else {
            -Fp::new(b.unsigned_abs())
        }
    }
}

impl Air for SpendAir {
    fn id(&self) -> &'static str {
        "xcr-pool-spend-v1"
    }
    fn width(&self) -> usize {
        WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        8
    }
    fn num_constraints(&self) -> usize {
        26
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let mut sel = vec![vec![Fp::ZERO; len]; 11];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_AK][row] = v;
        for (c, kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c; // start row of this cycle
            if c > 0 {
                let k = match kind {
                    Kind::Dummy => None,
                    Kind::Out(_) => Some(K_OUT),
                    Kind::Ak(_) => Some(K_AK),
                    Kind::Nkc(_) => Some(K_NKC),
                    Kind::Owner(_) => Some(K_OWNER),
                    Kind::Cm(_) => Some(K_CM),
                    Kind::Path(_, _) => Some(K_PATH),
                    Kind::Nf(_) => Some(K_NF),
                };
                if let Some(k) = k {
                    set(k, t - 1, Fp::ONE);
                }
                if let Kind::Path(_, l) = kind {
                    set(LVL, t - 1, Fp::new(1 << l));
                }
            }
            if matches!(kind, Kind::Ak(_) | Kind::Cm(_)) {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
            if let Kind::Out(_) = kind {
                for r in t..t + VALUE_BITS {
                    set(RC_WIN, r, Fp::ONE);
                }
                set(RC_END, t + VALUE_BITS, Fp::ONE);
            }
        }
        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);
        let (k_ak, k_nkc, k_owner, k_cm) = (per[K_AK], per[K_NKC], per[K_OWNER], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let b = next[BIT];

        // RPO state: rounds inside a permutation, the selected wiring between permutations.
        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, domain: E| -> E {
                match j - CAPACITY_START {
                    0 => n - konst::<E>(len),
                    1 => n - domain,
                    _ => n,
                }
            };
            let wire = |left: E, right: E, len: u64, domain: E| -> E {
                if j < 4 {
                    n - left
                } else if j < CAPACITY_START {
                    n - right
                } else {
                    cap(len, domain)
                }
            };
            let zero = E::ZERO;
            // A free half is expressed by comparing `n` with itself.
            let ak = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(AK_DOMAIN))
            };
            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN))
            };
            let owner = wire(cur[CMR + j % 4], cur[j % 4], 0, konst(OWNER_DOMAIN));
            let cm = if j < 4 {
                n - cur[j]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            let path = if j < 4 {
                (one - b) * (n - cur[j])
            } else if j < CAPACITY_START {
                b * (n - cur[j - 4])
            } else {
                n
            };
            let nf = wire(
                cur[CMR + j % 4],
                cur[NK + j % 4],
                0,
                E::from(nf_base(self.statement.era)) + cur[POS],
            );
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            out[j] = f * round[j]
                + k_ak * ak
                + k_nkc * nkc
                + k_owner * owner
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
        }
        let mut c = STATE_WIDTH;
        // NK: held, except when a new input starts.
        for j in 0..4 {
            out[c] = (one - k_ak) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        // CMR: held, or loaded with the digest just computed.
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        // POS: reset per input, plus 2^level for each right turn on the path.
        out[c] = k_ak * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_ak - k_path) * (next[POS] - cur[POS]);
        c += 1;
        // BIT: binary, and constant within a permutation.
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        // ACC: + each input value, - each output value.
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
        // Range check: RC starts at the output value and sheds one bit per row, ending at 0.
        out[c] = per[RC_WIN] * (cur[RC] - cur[RB] - konst::<E>(2) * next[RC])
            + k_out * (next[RC] - next[4])
            + per[RC_END] * cur[RC];
        c += 1;
        out[c] = cur[RB] * (cur[RB] - one);
        debug_assert_eq!(c + 1, 26);
    }

    fn boundaries(&self) -> Vec<Boundary> {
        let s = &self.statement;
        let mut b = Vec::new();
        let digest_at = |b: &mut Vec<Boundary>, row: usize, d: &Digest| {
            for (column, &value) in d.iter().enumerate() {
                b.push(Boundary { column, row, value });
            }
        };
        for (c, kind) in self.sched.iter().enumerate() {
            let end = CYCLE * c + CYCLE - 1;
            match *kind {
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) => digest_at(&mut b, end, &s.commitments[o]),
                _ => {}
            }
        }
        b.push(Boundary {
            column: ACC,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: ACC,
            row: self.rows() - 1,
            value: self.balance(),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![s.nullifiers.len() as u8, s.commitments.len() as u8];
        v.extend_from_slice(&digest_bytes(&s.root));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era(&mut v, s.era);
        v
    }
}

mod prover;
pub use prover::{
    SpendInput, prove_spend, prove_spend_in_era, spend_trace, spend_trace_in_era,
};

/// Verifies a spend proof against its public statement.
pub fn verify_spend(statement: &SpendStatement, proof: &StarkProof) -> Result<(), VerifyError> {
    let air = SpendAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, proof, &StarkParams::DEFAULT)
}

