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

//! Append-only note tree, frontier, and multi-era forest.

use std::cell::RefCell;
use std::sync::OnceLock;

use xcr_crypto::domain_hash;

use crate::field::Fp;
use crate::rpo::{self, Digest};

use super::notes::{digest_bytes, digest_from_bytes};

/// The last note-tree era ([`MultiEraNoteForest`]). `NF_DOMAIN + global_position` must stay below
/// the field modulus `p = 2^64 - 2^32 + 1` so that no two positions share a nullifier domain:
/// `(era + 1) * 2^32 + (2^32 - 1) < p` holds exactly while `era <= 2^32 - 3`.
pub const MAX_NOTE_ERA: u32 = u32::MAX - 2;

/// Depth of the note tree: room for 2^32 notes.
pub const TREE_DEPTH: usize = 32;

/// How a node keys a valid anchor (a note-tree root) of era `era`: the root's bytes in era 0, as
/// before eras existed, and the root tagged with its era in any later era. A transaction states
/// its anchor's era, and the anchor is found only under that era's key, so a transaction can't
/// spend against a root while claiming another era's nullifier domains.
pub fn anchor_key(era: u32, root: &Digest) -> xcr_types::Hash32 {
    if era == 0 {
        xcr_types::Hash32::from_bytes(digest_bytes(root))
    } else {
        domain_hash(
            "XCR.POOL.ERA_ANCHOR.V1",
            &[&era.to_le_bytes(), &digest_bytes(root)],
        )
    }
}

/// The pool's append-only note tree (RPO, depth [`TREE_DEPTH`]); empty leaves are zero.
///
/// The interior nodes are cached, and only the part above newly appended leaves is
/// recomputed: building the tree for `n` notes costs about `n` hashes once, an append costs
/// `TREE_DEPTH`, and roots and paths are free. It used to rebuild every level for each root or
/// path, 246 ms at 10,000 notes, several times per spend
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.3).
#[derive(Clone, Default)]
pub struct NoteTree {
    leaves: Vec<Digest>,
    /// Levels 1..=`TREE_DEPTH` (index 0 holds level 1), valid for the first `.1` leaves.
    cache: RefCell<(Vec<Vec<Digest>>, usize)>,
}

impl NoteTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Appends a commitment and returns its position.
    /// The leaf at `position`, if there is one.
    pub fn leaf(&self, position: u32) -> Option<Digest> {
        self.leaves.get(position as usize).copied()
    }

    pub fn append(&mut self, cm: Digest) -> u32 {
        self.leaves.push(cm);
        (self.leaves.len() - 1) as u32
    }

    fn empty_roots() -> &'static [Digest] {
        static EMPTY: OnceLock<Vec<Digest>> = OnceLock::new();
        EMPTY.get_or_init(|| {
            let mut e = vec![[Fp::ZERO; 4]];
            for i in 0..TREE_DEPTH {
                e.push(rpo::merge(&e[i], &e[i]));
            }
            e
        })
    }

    /// Brings the cached levels up to date with the leaves, recomputing only the nodes above
    /// leaves appended since the last refresh.
    fn refresh(&self) {
        let mut cache = self.cache.borrow_mut();
        let (levels, upto) = &mut *cache;
        if *upto == self.leaves.len() && levels.len() == TREE_DEPTH {
            return;
        }
        levels.resize(TREE_DEPTH, Vec::new());
        let empty = Self::empty_roots();
        let mut first_changed = *upto;
        for d in 0..TREE_DEPTH {
            let (below, here) = levels.split_at_mut(d);
            let child: &[Digest] = if d == 0 { &self.leaves } else { &below[d - 1] };
            let parent = &mut here[0];
            let start = first_changed / 2;
            parent.truncate(start);
            for j in start..child.len().div_ceil(2) {
                parent.push(rpo::merge(
                    &child[2 * j],
                    child.get(2 * j + 1).unwrap_or(&empty[d]),
                ));
            }
            first_changed = start;
        }
        *upto = self.leaves.len();
    }

    pub fn root(&self) -> Digest {
        self.refresh();
        self.cache.borrow().0[TREE_DEPTH - 1]
            .first()
            .copied()
            .unwrap_or(Self::empty_roots()[TREE_DEPTH])
    }

    /// The sibling at every level for the leaf at `position`.
    pub fn path(&self, position: u32) -> Option<Vec<Digest>> {
        let p = position as usize;
        if p >= self.leaves.len() {
            return None;
        }
        self.refresh();
        let cache = self.cache.borrow();
        let empty = Self::empty_roots();
        Some(
            (0..TREE_DEPTH)
                .map(|d| {
                    let level: &[Digest] = if d == 0 {
                        &self.leaves
                    } else {
                        &cache.0[d - 1]
                    };
                    *level.get((p >> d) ^ 1).unwrap_or(&empty[d])
                })
                .collect(),
        )
    }
}

/// Recomputes the root from a leaf, its position and its path.
pub fn root_from_path(leaf: &Digest, position: u32, path: &[Digest]) -> Digest {
    path.iter().enumerate().fold(*leaf, |node, (d, sib)| {
        if (position >> d) & 1 == 0 {
            rpo::merge(&node, sib)
        } else {
            rpo::merge(sib, &node)
        }
    })
}

/// The note tree as a node keeps it: the leaf count and the last complete left node at each
/// level, so appending and computing the root are `O(depth)` however many notes exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteFrontier {
    len: u64,
    filled: [Digest; TREE_DEPTH],
}

impl Default for NoteFrontier {
    fn default() -> Self {
        Self {
            len: 0,
            filled: [[Fp::ZERO; 4]; TREE_DEPTH],
        }
    }
}

impl NoteFrontier {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends a leaf and returns its position, or `None` when the tree is full.
    pub fn append(&mut self, leaf: Digest) -> Option<u32> {
        let pos = u32::try_from(self.len).ok()?;
        let mut node = leaf;
        let mut idx = self.len;
        for filled in self.filled.iter_mut() {
            if idx & 1 == 0 {
                *filled = node;
                break;
            }
            node = rpo::merge(filled, &node);
            idx >>= 1;
        }
        self.len += 1;
        Some(pos)
    }

    /// `len (8) ‖ 32 x 32-byte filled nodes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.len.to_le_bytes().to_vec();
        self.filled
            .iter()
            .for_each(|d| out.extend_from_slice(&digest_bytes(d)));
        out
    }

    /// Parses a frontier; empty input is the empty tree.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        if bytes.len() != 8 + 32 * TREE_DEPTH {
            return None;
        }
        let len = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        let mut filled = [[Fp::ZERO; 4]; TREE_DEPTH];
        for (f, c) in filled.iter_mut().zip(bytes[8..].as_chunks::<32>().0) {
            *f = digest_from_bytes(c)?;
        }
        (len <= 1 << TREE_DEPTH).then_some(Self { len, filled })
    }

    pub fn root(&self) -> Digest {
        let empty = NoteTree::empty_roots();
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(TREE_DEPTH) {
            node = if (self.len >> d) & 1 == 1 {
                rpo::merge(&self.filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        node
    }
}

/// Multi-era shielded note forest (`docs/LONG_TERM_SUSTAINABILITY.md` #17): automatically freezes
/// full `2^32`-note `NoteFrontier` eras into `frozen_era_roots` and rolls seamlessly into
/// `active_era + 1`, expanding lifetime shielded capacity from `4.29B` notes to about
/// `1.84 x 10^19` notes (eras `0..=MAX_NOTE_ERA`). A note's nullifier and clean-set leaf are
/// scoped by its [`global_position`], so the same commitment at the same index in two eras is two
/// different notes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiEraNoteForest {
    pub active_era: u32,
    pub frozen_era_roots: Vec<Digest>,
    pub active_frontier: NoteFrontier,
}

impl MultiEraNoteForest {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `leaf` into the active `NoteFrontier`, rolling into `active_era + 1` if full.
    /// Returns `(era_id, position_in_era)`.
    pub fn append(&mut self, leaf: Digest) -> Option<(u32, u32)> {
        if let Some(pos) = self.active_frontier.append(leaf) {
            return Some((self.active_era, pos));
        }
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        self.frozen_era_roots.push(self.active_frontier.root());
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        let pos = self.active_frontier.append(leaf)?;
        Some((self.active_era, pos))
    }

    /// Force-rolls the current era into `frozen_era_roots` (for epoch-scheduled era transitions).
    /// The node never does this: it rolls only when an era is full, which keeps a note's
    /// [`global_position`] equal to its index in the pool's note list.
    pub fn rollover_era(&mut self) -> Option<(u32, Digest)> {
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        let frozen_root = self.active_frontier.root();
        self.frozen_era_roots.push(frozen_root);
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        Some((next_era, frozen_root))
    }

    /// Returns `true` if `candidate_root` matches either the active era root or any frozen historical era root.
    pub fn accepts_root(&self, candidate_root: &Digest) -> bool {
        &self.active_frontier.root() == candidate_root
            || self.frozen_era_roots.iter().any(|r| r == candidate_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_tree_matches_a_fresh_build_after_every_append() {
        let mut grown = NoteTree::new();
        for i in 0..70u64 {
            grown.append([Fp::new(i * 7 + 1), Fp::new(i), Fp::ONE, Fp::ZERO]);
            if i % 3 == 0 || i == 69 {
                let mut fresh = NoteTree::new();
                for leaf in &grown.leaves {
                    fresh.append(*leaf);
                }
                assert_eq!(grown.root(), fresh.root(), "after {} leaves", i + 1);
                for p in [0, i as u32 / 2, i as u32] {
                    assert_eq!(grown.path(p), fresh.path(p));
                    let path = grown.path(p).unwrap();
                    assert_eq!(
                        root_from_path(&grown.leaves[p as usize], p, &path),
                        grown.root()
                    );
                }
            }
        }
        // A clone keeps its own cache.
        let copy = grown.clone();
        grown.append([Fp::new(999); 4]);
        assert_ne!(copy.root(), grown.root());
    }
}
