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


//! Held payments: an amount kept for a recipient until they claim it or it expires.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{sign_held_payment_claim, sign_held_payment_create};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Holds a payment for `recipient_address`, which may not be registered yet; refunded after expiry.
pub fn cli_held_payment_create(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let recipient = if let Some(addr) = xcr_crypto::parse_payable_address(recipient_str.trim()) {
        addr
    } else {
        cli_resolve_pocket_address(recipient_str, node_addr)?
    };
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, claim_id, sig65) = sign_held_payment_create(
        &crate::cli_chain(),
        &seed,
        &recipient,
        amount,
        expiry_unix,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Claims a held payment, creating and funding the recipient's Pocket in one round trip.
pub fn cli_held_payment_claim(
    wallet_path: &WalletFile,
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_held_payment_claim_with_seed(&seed, claim_id_hex, node_addr)
}

pub fn cli_held_payment_claim_with_seed(
    seed: &[u8; 32],
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let claim_id = Hash32::from_bytes(decode_hex32_cli(claim_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "claim-id must be 64 hex chars")
    })?);
    let (actor, actor_pubkey, _, sig65) =
        sign_held_payment_claim(&crate::cli_chain(), seed, &claim_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id,
            actor,
            actor_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
