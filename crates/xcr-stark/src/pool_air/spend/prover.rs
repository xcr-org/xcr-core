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
//! Building a spend proof.
//!
//! A wallet uses this to make a proof. Every node checks the proof with [`super::verify_spend`]
//! and does not need this file to agree on the result.

use super::*;

/// One input note and the secrets to spend it.
#[derive(Clone, Debug)]
pub struct SpendInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
}

/// Builds the statement and trace for a spend, checking the witness along the way.
pub fn spend_trace(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    spend_trace_in_era(0, root, inputs, outputs, binding)
}

/// [`spend_trace`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn spend_trace_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    let bad = StarkError::InvalidTrace;
    if outputs.iter().any(|o| o.value > MAX_NOTE_VALUE) {
        return Err(bad("output value too large"));
    }
    let mut nullifiers = Vec::new();
    for inp in inputs {
        let owner = owner_of(
            &spend_auth_key(&inp.ask),
            &nullifier_key_commitment(&inp.nk),
        );
        if owner != inp.note.owner || inp.path.len() != TREE_DEPTH {
            return Err(bad("input keys don't own the note"));
        }
        if era > MAX_NOTE_ERA {
            return Err(bad("note era out of range"));
        }
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let sum = |v: &mut dyn Iterator<Item = u64>| v.map(i128::from).sum::<i128>();
    let balance =
        sum(&mut inputs.iter().map(|i| i.note.value)) - sum(&mut outputs.iter().map(|o| o.value));
    let statement = SpendStatement {
        root,
        era,
        nullifiers,
        commitments: outputs.iter().map(Note::commitment).collect(),
        value_balance: i64::try_from(balance).map_err(|_| bad("balance out of range"))?,
        binding,
    };
    let air = SpendAir::new(statement).ok_or(bad("unsupported shape or repeated nullifier"))?;
    Ok(build_trace(air, inputs, outputs, &mut |_, _, _| {}))
}

/// The trace for `air` from a witness, without checking it (the circuit does that).
/// `tamper` sees each permutation's input state and registers before they are written
/// (a no-op for honest proofs; soundness tests use it to play a cheating prover).
type Tamper<'a> = dyn FnMut(Kind, &mut [Fp; STATE_WIDTH], &mut Registers) + 'a;

/// The registers a permutation starts with (tamperable in soundness tests).
struct Registers {
    nk: [Fp; 4],
    cmr: [Fp; 4],
    pos: Fp,
    acc: Fp,
}

fn build_trace(
    air: SpendAir,
    inputs: &[SpendInput],
    outputs: &[Note],
    tamper: &mut Tamper<'_>,
) -> (SpendAir, Vec<Vec<Fp>>) {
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
            Kind::Out(o) => {
                let n = &outputs[o];
                set(
                    &n.owner,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                );
                acc -= Fp::new(n.value);
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].ask, &[Fp::ZERO; 4], 4, Fp::new(AK_DOMAIN));
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN)),
            Kind::Owner(_) => set(&cmr, &digest, 0, Fp::new(OWNER_DOMAIN)),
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
        let mut regs = Registers { nk, cmr, pos, acc };
        tamper(*kind, &mut s, &mut regs);
        (nk, cmr, pos, acc) = (regs.nk, regs.cmr, regs.pos, regs.acc);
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
        if matches!(kind, Kind::Ak(_) | Kind::Cm(_)) {
            cmr = rpo::digest_of(&s);
        }
        if let Kind::Out(o) = *kind {
            let v = outputs[o].value;
            let start = CYCLE * c;
            for k in 0..=VALUE_BITS {
                t[RC][start + k] = Fp::new(v >> k);
                if k < VALUE_BITS {
                    t[RB][start + k] = Fp::new((v >> k) & 1);
                }
            }
        }
        prev = s;
    }
    (air, t)
}

/// Proves a spend. `seed` must be fresh secret randomness.
pub fn prove_spend(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    prove_spend_in_era(0, root, inputs, outputs, binding, seed)
}

/// [`prove_spend`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_spend_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    let (air, trace) = spend_trace_in_era(era, root, inputs, outputs, binding)?;
    let proof = crate::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

#[cfg(test)]
mod cheating {
    use super::*;
    use crate::pool::{NoteTree, SpendingKey, nullifier};

    fn note(owner: Digest, value: u64, tag: u64) -> Note {
        Note {
            owner,
            value,
            r: [Fp::new(tag), Fp::new(tag + 1), Fp::new(tag + 2)],
            memo: Vec::new(),
        }
    }

    struct World {
        tree: NoteTree,
        alice: SpendingKey,
        input: SpendInput,
    }

    fn world() -> World {
        let alice = SpendingKey::from_seed(&[0xA1; 32]);
        let mut tree = NoteTree::new();
        tree.append([Fp::new(77); 4]);
        let n = note(alice.owner(), 100, 10);
        let position = tree.append(n.commitment());
        tree.append([Fp::new(78); 4]);
        let input = SpendInput {
            note: n,
            position,
            path: tree.path(position).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };
        World { tree, alice, input }
    }

    fn try_prove(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, &mut |_, _, _| {});
        crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn try_tampered(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
        tamper: &mut Tamper<'_>,
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, tamper);
        crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn honest_statement(w: &World, outputs: &[Note], value_balance: i64) -> SpendStatement {
        SpendStatement {
            root: w.tree.root(),
            era: 0,
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position,
            )],
            commitments: outputs.iter().map(Note::commitment).collect(),
            value_balance,
            binding: [0; 32],
        }
    }

    #[test]
    fn the_honest_baseline_proves() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = honest_statement(&w, &outs, 10);
        let proof = try_prove(st.clone(), std::slice::from_ref(&w.input), &outs).unwrap();
        assert_eq!(verify_spend(&st, &proof), Ok(()));
    }

    #[test]
    fn creating_value_is_impossible() {
        let w = world();
        // 100 in, 150 out, claiming a zero balance.
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn faking_the_running_balance_is_refused() {
        // 100 in, 150 out, claiming zero: the cheater resets the accumulator before the end.
        // Stopped by the ACC constraint.
        let w = world();
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Nf(0) {
                    regs.acc = Fp::ZERO;
                }
            },
        ));
    }

    #[test]
    fn an_out_of_range_output_is_impossible() {
        let w = world();
        // Wrapping around the field: an output worth 2^60 + 100 "balanced" against 100 in
        // and a huge deposit claim would mint value if values weren't range checked.
        for value in [1u64 << VALUE_BITS, u64::MAX >> 1] {
            let outs = [note(w.alice.owner(), value, 50)];
            let balance = 100 - i128::from(value);
            let st = SpendStatement {
                value_balance: balance.clamp(-(4 * MAX_NOTE_VALUE as i128), 0) as i64,
                ..honest_statement(&w, &outs, 0)
            };
            assert_eq!(
                try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    #[test]
    fn someone_elses_note_cannot_be_spent() {
        let w = world();
        let mallory = SpendingKey::from_seed(&[0xBB; 32]);
        let outs = [note(mallory.owner(), 90, 50)];
        // Mallory knows the note's contents and position (say, from a viewing key) but not
        // Alice's spend secret.
        for (ask, nk) in [
            (mallory.ask, w.alice.nk),
            (w.alice.ask, mallory.nk),
            (mallory.ask, mallory.nk),
        ] {
            let input = SpendInput {
                ask,
                nk,
                ..w.input.clone()
            };
            let st = SpendStatement {
                nullifiers: vec![nullifier(&w.input.note.commitment(), &nk, w.input.position)],
                ..honest_statement(&w, &outs, 10)
            };
            assert_eq!(
                try_prove(st, &[input], &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    #[test]
    fn a_note_outside_the_tree_or_a_wrong_nullifier_is_impossible() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        // A note that was never added to the tree.
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let input = SpendInput {
            note: fake.clone(),
            ..w.input.clone()
        };
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // The real note with a nullifier for another position (a second spend of the same note).
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // A forged path position (claiming another leaf's place) breaks the root.
        let input = SpendInput {
            position: w.input.position + 1,
            ..w.input.clone()
        };
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn an_output_commitment_must_match_its_contents() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let mut st = honest_statement(&w, &outs, 10);
        st.commitments[0][0] += Fp::ONE;
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }
    // Each test below is a real attack aimed at one constraint: it builds a trace that is
    // consistent everywhere except that constraint, so removing the constraint lets it prove.

    fn refused(r: Result<StarkProof, StarkError>) {
        assert_eq!(r.unwrap_err(), StarkError::ConstraintsNotSatisfied);
    }

    #[test]
    fn double_spend_with_a_second_nullifier_key_is_refused() {
        // Alice spends her note again under a made-up nk, wiring her real H(nk) into the owner
        // so the commitment and root still match. Stopped by the owner wiring.
        let w = world();
        let fake_nk = [Fp::new(5); 4];
        let real_nkc = nullifier_key_commitment(&w.alice.nk);
        let input = SpendInput {
            nk: fake_nk,
            ..w.input.clone()
        };
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake_nk,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Owner(0) {
                s[4..8].copy_from_slice(&real_nkc);
            }
        }));
    }

    #[test]
    fn an_arbitrary_nullifier_is_refused() {
        // Stopped by the nullifier wiring (right half must be NK).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let junk = [Fp::new(9); 4];
        let st = SpendStatement {
            nullifiers: vec![rpo::merge_in_domain(
                &w.input.note.commitment(),
                &junk,
                Fp::new(NF_DOMAIN + u64::from(w.input.position)),
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, s, _| {
                if k == Kind::Nf(0) {
                    s[4..8].copy_from_slice(&junk);
                }
            },
        ));
    }

    #[test]
    fn switching_nullifier_key_mid_spend_is_refused() {
        // nk is right for the owner check, then swapped before the nullifier. Stopped by the
        // NK register hold.
        let w = world();
        let fake = [Fp::new(6); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Cm(0) {
                    regs.nk = fake;
                }
            },
        ));
    }

    #[test]
    fn switching_the_commitment_before_the_nullifier_is_refused() {
        // Stopped by the CMR register hold.
        let w = world();
        let other = [Fp::new(4); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&other, &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 1) {
                    regs.cmr = other;
                }
            },
        ));
    }

    #[test]
    fn a_fake_position_in_the_nullifier_is_refused() {
        // Stopped by the POS register (only path bits may change it).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let fake_pos = w.input.position + (1 << 20);
        let st = SpendStatement {
            nullifiers: vec![nullifier(&w.input.note.commitment(), &w.alice.nk, fake_pos)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 5) {
                    regs.pos += Fp::new(1 << 20);
                }
            },
        ));
    }

    #[test]
    fn spending_a_fake_note_with_another_leafs_path_is_refused() {
        // A million-credit note that was never added, proven with leaf 0's real path. Stopped
        // by the path wiring (the path must start from the note's own commitment).
        let w = world();
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let leaf0 = [Fp::new(77); 4];
        let input = SpendInput {
            note: fake.clone(),
            position: 0,
            path: w.tree.path(0).unwrap(),
            ..w.input.clone()
        };
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, 0)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Path(0, 0) {
                s[..4].copy_from_slice(&leaf0);
            }
        }));
    }
}
