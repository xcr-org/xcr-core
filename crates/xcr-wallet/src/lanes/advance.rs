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
//! Moving this wallet's payment lane forward.

use std::io;
use std::net::SocketAddr;

use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::sign_lane_advance;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{WalletFile, load_wallet_seed};

/// Moves this wallet's payment lane `lane_id` forward to `new_seq` without paying anyone, for
/// the network's minimum fee. Every payment already signed on that lane with a lower sequence
/// number can then never be made: this is how a schedule of pre-signed payments is cancelled.
pub fn cli_lane_advance(
    wallet_path: &WalletFile,
    lane_id: u32,
    new_seq: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_lane_advance(&crate::cli_chain(), &seed, lane_id, new_seq, fee)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::LaneAdvance {
            tx_id,
            sender,
            sender_pubkey,
            lane_id,
            new_seq,
            fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
