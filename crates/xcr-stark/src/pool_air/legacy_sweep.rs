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

//! Legacy-sweep statement, witness, AIR, prover, and verifier.

use crate::pool::{LK_DOMAIN, legacy_auth_key};
use super::{
    ACC, Air, BIT, Boundary, CAPACITY_START, CM_DOMAIN, CMR, CYCLE, Digest, FieldElement, Fp, K_AK,
    K_CM, K_NF, K_NKC, K_OUT, K_OWNER, K_PATH, Kind, LOAD_CMR, LVL, MAX_NOTE_ERA, MAX_NOTE_VALUE,
    NK, NKC_DOMAIN, NUM_ROUNDS, Note, OWNER_DOMAIN, POS, RB, RC, RC_END, RC_WIN, STATE_WIDTH,
    StarkError, StarkParams, StarkProof, TREE_DEPTH, VALUE_BITS, VerifyError, WIDTH, digest_bytes,
    konst, nf_base, nullifier_in_era, nullifier_key_commitment, owner_of, push_era,
    round_constraints, round_periodic_columns, rpo, schedule,
};

// =============================================================================================
// Branch B: Estate / Legacy Sweep Circuit (`LegacySweepAir`)
// =============================================================================================

/// Public statement for a **Branch-B (`LegacySweepAir`)** shielded estate sweep.
///
/// Proves without `ask` that:
/// 1. The executor knows `lsk` such that `H_LK(lsk) == lk`.
/// 2. The executor knows `(ak, nk)` such that `H_OWNER(ak, H_NKC(nk)) == owner`.
/// 3. Each input note belongs to `owner`, sits in `root`, and produces `nullifiers[i]`.
/// 4. Every output dummy note has **exact value `0`**, forcing `100%` of `sum(inputs) - fee` out
///    into `value_balance` where consensus routes it strictly through `account`'s finalized
///    `LegacySplitPolicy` basis-point splitter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySweepStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to (as in [`SpendStatement::era`]).
    pub era: u32,
    pub owner: Digest,
    pub lk: Digest,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    pub value_balance: i64,
    pub binding: [u8; 32],
}

/// Witness for one input note in a Branch-B [`LegacySweepAir`] proof (requires no `ask`).
#[derive(Clone, Debug)]
pub struct LegacySweepInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ak: Digest,
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
}

pub struct LegacySweepAir {
    statement: LegacySweepStatement,
    sched: Vec<Kind>,
}

impl LegacySweepAir {
    pub fn new(statement: LegacySweepStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if !(1..=2).contains(&i)
            || o != 1
            || statement.value_balance <= 0
            || (statement.value_balance as u64) > 2 * MAX_NOTE_VALUE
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
}

impl Air for LegacySweepAir {
    fn id(&self) -> &'static str {
        "xcr-pool-legacy-sweep-v1"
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
            let t = CYCLE * c;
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
            if matches!(kind, Kind::Cm(_)) {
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
        let (k_lk, k_nkc, k_owner, k_cm) = (per[K_AK], per[K_NKC], per[K_OWNER], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let b = next[BIT];

        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, domain: E| -> E {
                match j - CAPACITY_START {
                    0 => n - konst::<E>(len),
                    1 => n - domain,
                    _ => n,
                }
            };
            let zero = E::ZERO;
            let lk_step = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(LK_DOMAIN))
            };
            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN))
            };
            // `left` (`ak`) is witnessed freely and locked by the `Kind::Owner` output boundary;
            // `right` is wired to `cur[0..4]` (`H_NKC(NK)`).
            let owner = if j < 4 {
                zero
            } else if j < CAPACITY_START {
                n - cur[j % 4]
            } else {
                cap(0, konst(OWNER_DOMAIN))
            };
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
            let nf = if j < 4 {
                n - cur[CMR + j % 4]
            } else if j < CAPACITY_START {
                n - cur[NK + j % 4]
            } else {
                cap(0, E::from(nf_base(self.statement.era)) + cur[POS])
            };
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            out[j] = f * round[j]
                + k_lk * lk_step
                + k_nkc * nkc
                + k_owner * owner
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
        }
        let mut c = STATE_WIDTH;
        for j in 0..4 {
            out[c] = (one - k_lk) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        out[c] = k_lk * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_lk - k_path) * (next[POS] - cur[POS]);
        c += 1;
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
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
            let start = CYCLE * c;
            let end = start + CYCLE - 1;
            match *kind {
                Kind::Ak(_) => digest_at(&mut b, end, &s.lk),
                Kind::Owner(_) => digest_at(&mut b, end, &s.owner),
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) => {
                    // Enforce `output.value == 0` so 100% of value exits to the LegacySplitPolicy!
                    b.push(Boundary {
                        column: RC,
                        row: start,
                        value: Fp::ZERO,
                    });
                    digest_at(&mut b, end, &s.commitments[o]);
                }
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
            value: Fp::new(s.value_balance as u64),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![s.nullifiers.len() as u8, s.commitments.len() as u8];
        v.extend_from_slice(&digest_bytes(&s.root));
        v.extend_from_slice(&digest_bytes(&s.owner));
        v.extend_from_slice(&digest_bytes(&s.lk));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era(&mut v, s.era);
        v
    }
}

/// Proves a Branch-B legacy estate sweep (`zero_output` must have `value == 0`).
pub fn prove_legacy_sweep(
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    prove_legacy_sweep_in_era(0, root, inputs, zero_output, binding, seed)
}

/// [`prove_legacy_sweep`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_legacy_sweep_in_era(
    era: u32,
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    let bad = StarkError::InvalidTrace;
    if era > MAX_NOTE_ERA {
        return Err(bad("note era out of range"));
    }
    if inputs.is_empty() || inputs.len() > 2 {
        return Err(bad("legacy sweep requires 1 or 2 input notes"));
    }
    if zero_output.value != 0 {
        return Err(bad("legacy sweep dummy output note must have value 0"));
    }
    let owner = inputs[0].note.owner;
    let lk = legacy_auth_key(&inputs[0].lsk);
    let mut nullifiers = Vec::with_capacity(inputs.len());
    let mut total_in: u64 = 0;
    for inp in inputs {
        let computed_owner = owner_of(&inp.ak, &nullifier_key_commitment(&inp.nk));
        if computed_owner != owner
            || inp.note.owner != owner
            || legacy_auth_key(&inp.lsk) != lk
            || inp.path.len() != TREE_DEPTH
        {
            return Err(bad("legacy sweep keys do not match note owner"));
        }
        total_in = total_in
            .checked_add(inp.note.value)
            .ok_or(bad("legacy sweep input sum overflow"))?;
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let statement = LegacySweepStatement {
        root,
        era,
        owner,
        lk,
        nullifiers,
        commitments: vec![zero_output.commitment()],
        value_balance: i64::try_from(total_in)
            .map_err(|_| bad("legacy sweep balance out of range"))?,
        binding,
    };
    let air = LegacySweepAir::new(statement).ok_or(bad("invalid legacy sweep statement"))?;
    let rows = air.rows();
    let era = air.statement.era;
    let mut t = vec![vec![Fp::ZERO; rows]; WIDTH];
    let (mut nk, mut cmr, mut pos, mut acc) = ([Fp::ZERO; 4], [Fp::ZERO; 4], Fp::ZERO, Fp::ZERO);
    let mut prev = [Fp::ZERO; STATE_WIDTH];

    for (c, kind) in air.sched.iter().enumerate() {
        let digest = rpo::digest_of(&prev);
        let mut s = [Fp::ZERO; STATE_WIDTH];
        let mut bit = Fp::ZERO;
        let mut set = |l: &[Fp], r: &[Fp], len: u64, domain: Fp| {
            s[..4].copy_from_slice(l);
            s[4..8].copy_from_slice(r);
            s[CAPACITY_START] = Fp::new(len);
            s[CAPACITY_START + 1] = domain;
        };
        match *kind {
            Kind::Dummy => {}
            Kind::Out(_) => {
                set(
                    &zero_output.owner,
                    &[
                        Fp::ZERO,
                        zero_output.r[0],
                        zero_output.r[1],
                        zero_output.r[2],
                    ],
                    0,
                    Fp::new(CM_DOMAIN),
                );
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].lsk, &[Fp::ZERO; 4], 4, Fp::new(LK_DOMAIN));
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN)),
            Kind::Owner(i) => set(&inputs[i].ak, &digest, 0, Fp::new(OWNER_DOMAIN)),
            Kind::Cm(i) => {
                let n = &inputs[i].note;
                set(
                    &digest,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                );
                acc += Fp::new(n.value);
            }
            Kind::Path(i, l) => {
                let sib = inputs[i].path[l];
                if (inputs[i].position >> l) & 1 == 1 {
                    bit = Fp::ONE;
                    pos += Fp::new(1 << l);
                    set(&sib, &digest, 0, Fp::ZERO);
                } else {
                    set(&digest, &sib, 0, Fp::ZERO);
                }
            }
            Kind::Nf(_) => set(&cmr, &nk, 0, nf_base(era) + pos),
        }
        for r in 0..CYCLE {
            let row = CYCLE * c + r;
            for j in 0..STATE_WIDTH {
                t[j][row] = s[j];
            }
            for j in 0..4 {
                t[NK + j][row] = nk[j];
                t[CMR + j][row] = cmr[j];
            }
            t[POS][row] = pos;
            t[BIT][row] = bit;
            t[ACC][row] = acc;
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }
        if matches!(kind, Kind::Cm(_)) {
            cmr = rpo::digest_of(&s);
        }
        prev = s;
    }
    let proof = crate::prove(&air, &t, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Verifies a Branch-B legacy sweep STARK proof against its public statement.
pub fn verify_legacy_sweep(
    statement: &LegacySweepStatement,
    proof: &StarkProof,
) -> Result<(), VerifyError> {
    let air = LegacySweepAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, proof, &StarkParams::DEFAULT)
}
