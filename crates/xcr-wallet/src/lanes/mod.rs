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


//! Paying on a parallel lane. Moving a lane forward is [`advance`].

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::Keypair;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::sign_parallel_lane_pay;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_parallel_lane_pay(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let owner = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let shield_to = crate::co_pilot::ShieldTo::both(recipient_str, recipient);
    crate::co_pilot::gate(&seed, &shield_to, amount)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) = sign_parallel_lane_pay(
        &crate::cli_chain(),
        &seed,
        &recipient,
        lane_id,
        next_lane_seq,
        amount,
        fee,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq: next_lane_seq,
            amount,
            fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        crate::co_pilot::remember_paid(&seed, &shield_to);
    }
    Ok(resp)
}

mod advance;
pub use advance::cli_lane_advance;

