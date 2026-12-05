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
//! **Moving a payment lane forward.**
//!
//! The owner advances a lane's sequence without paying anyone. Every payment already signed
//! on that lane with a lower sequence number can never be made.

use super::MAX_LANE_ID;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// The highest sequence number a lane can be advanced to ([`check_lane_advance`]). Payments move
/// a lane one step at a time, so no lane that stops here can ever count up to `u64::MAX`.
pub const MAX_LANE_ADVANCE_SEQ: u64 = 1 << 62;

/// What the Pocket's owner signs to move a lane forward to `new_seq` without paying anyone. It
/// is also the operation's id.
///
/// Every payment already signed on that lane with a sequence number below `new_seq` can then
/// never be made: a lane's number only goes up. This is how a schedule of pre-signed payments
/// is cancelled with one signature.
pub fn lane_advance_digest(
    chain: &ChainDomain,
    sender: &Address,
    lane_id: u32,
    new_seq: u64,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LANE.ADVANCE.V2",
        chain,
        &[
            sender.as_bytes(),
            &lane_id.to_le_bytes(),
            &new_seq.to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs moving lane `lane_id` forward to `new_seq`: `(sender, pubkey, tx_id, signature)`.
pub fn sign_lane_advance(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    lane_id: u32,
    new_seq: u64,
    fee: Amount,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if lane_id == 0 || lane_id > MAX_LANE_ID {
        return Err("lane_id must be 1..=10000");
    }
    if new_seq == 0 || new_seq > MAX_LANE_ADVANCE_SEQ {
        return Err("a lane can only be moved forward, and no further than 2^62");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let tx_id = lane_advance_digest(chain, &sender, lane_id, new_seq, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((sender, kp.public_key(), tx_id, sig65))
}

/// Why moving a lane forward is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneAdvanceError {
    /// Lanes are numbered `1..=MAX_LANE_ID`.
    BadLane { lane_id: u32 },
    /// The lane already expects `current_seq`, which is at or past `new_seq`.
    NotForward { current_seq: u64, new_seq: u64 },
    /// `new_seq` is above [`MAX_LANE_ADVANCE_SEQ`].
    TooFar { new_seq: u64 },
}

impl core::fmt::Display for LaneAdvanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadLane { lane_id } => {
                write!(
                    f,
                    "payment lane {lane_id} doesn't exist (lanes are 1 to 10000)"
                )
            }
            Self::NotForward {
                current_seq,
                new_seq,
            } => write!(
                f,
                "a payment lane can only move forward: it is at {current_seq}, asked for {new_seq}"
            ),
            Self::TooFar { new_seq } => {
                write!(f, "a payment lane can't be moved as far as {new_seq}")
            }
        }
    }
}

/// Whether lane `lane_id`, which now expects `current_seq` (0 for a lane never used), may be
/// moved forward to `new_seq`. On `Ok` the handler stores `new_seq` as the lane's next number.
pub const fn check_lane_advance(
    lane_id: u32,
    current_seq: u64,
    new_seq: u64,
) -> Result<(), LaneAdvanceError> {
    if lane_id == 0 || lane_id > MAX_LANE_ID {
        return Err(LaneAdvanceError::BadLane { lane_id });
    }
    if new_seq <= current_seq {
        return Err(LaneAdvanceError::NotForward {
            current_seq,
            new_seq,
        });
    }
    if new_seq > MAX_LANE_ADVANCE_SEQ {
        return Err(LaneAdvanceError::TooFar { new_seq });
    }
    Ok(())
}
