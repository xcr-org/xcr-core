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


//! Presigned transfers prepared, signed offline and broadcast later.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{PresignedTransfer, PresignedTransferV2, hex_decode, hex_encode};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex33_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let sender = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    Ok(req.to_uri())
}

/// Prepares a pre-signed transfer that no node accepts before `not_before_unix`
/// (`xcrpresigned2_...`), on its own payment lane. The time is compared with the time of the
/// seal that would run the payment, never with a device's clock.
pub fn cli_presigned_prepare_not_before(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    not_before_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let sender = xcr_sdk::pocket_keypair(&seed).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransferV2 {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        not_before_unix,
    };
    Ok(req.to_uri())
}

/// Signs an `xcrpresigned1_...` or `xcrpresigned2_...` transfer offline on an air-gapped
/// machine (`0` network I/O).
pub fn cli_presigned_sign_offline(
    wallet_path: &WalletFile,
    presigned_uri: &str,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    if let Some(req) = PresignedTransferV2::from_uri(presigned_uri) {
        // Signing is what authorises the payment; anyone can broadcast it afterwards.
        crate::co_pilot::gate(
            &seed,
            &crate::co_pilot::ShieldTo::address(req.recipient),
            req.amount,
        )?;
        let (pk, sig65) = req
            .sign_offline(&crate::cli_chain(), &seed)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        return Ok(format!(
            "{:02x}{}:{}",
            pk.scheme as u8,
            pk.merkle_root,
            hex_encode(&sig65)
        ));
    }
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
        )
    })?;
    // Signing is what authorises the payment; anyone can broadcast it afterwards.
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::address(req.recipient),
        req.amount,
    )?;
    let (pk, sig65) = req
        .sign_offline(&crate::cli_chain(), &seed)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    let sig_hex = hex_encode(&sig65);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed transfer: an `xcrpresigned1_...` one over `ParallelLanePay`,
/// an `xcrpresigned2_...` one over `ParallelLanePayV2`. A node refuses the second kind until
/// its time has come; it can then be broadcast again.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let v2 = PresignedTransferV2::from_uri(presigned_uri);
    let v1 = if v2.is_some() {
        None
    } else {
        Some(PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
            )
        })?)
    };
    let (pk_hex, sig_hex) = signed_bundle.trim().split_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected `<pubkey66>:<sig130>`",
        )
    })?;
    let pk_raw = decode_hex33_cli(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let scheme = SignatureScheme::from_u8(pk_raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key scheme"))?;
    let sender_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(pk_raw[1..33].try_into().unwrap()),
    };
    let sig65 = hex_decode(sig_hex)
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sig must be valid hex"))?;
    let request = match (v1, v2) {
        (_, Some(req)) => NodeRpcRequest::ParallelLanePayV2 {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            not_before_unix: req.not_before_unix,
            sig65,
        },
        (Some(req), None) => NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            sig65,
        },
        (None, None) => unreachable!("one of the two forms was read above"),
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}
