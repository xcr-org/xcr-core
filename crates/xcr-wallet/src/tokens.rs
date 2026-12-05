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


//! Tokens and group pledges.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net_link::{AssetWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{TokenIssue, sign_group_pledge_create, sign_group_pledge_join, sign_token_send};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_issue_token(
    wallet_path: &WalletFile,
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_issue_token_with_seed(&seed, ticker, total_supply, salt, node_addr)
}

pub fn cli_issue_token_with_seed(
    seed: &[u8; 32],
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mint = TokenIssue::sign_new(
        &crate::cli_chain(),
        seed,
        ticker,
        total_supply,
        0,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::IssueToken {
            asset_id: mint.asset_id,
            issuer: mint.issuer,
            issuer_pubkey: mint.issuer_pubkey,
            ticker: mint.ticker,
            total_supply: mint.total_supply,
            decimals: mint.decimals,
            fee: mint.fee,
            salt: mint.salt,
            sig65: mint.sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_send_token(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_send_token_with_seed(&seed, asset_hex, recipient_str, units, salt, node_addr)
}

pub fn cli_send_token_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, xfer_id, sig65) = sign_token_send(
        &crate::cli_chain(),
        seed,
        &asset_id,
        &recipient,
        units,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::SendToken {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_tokens(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<Vec<AssetWireRecord>> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::pocket_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetTokenBalances { owner },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AssetPortfolio { assets } => Ok(assets),
        other => Err(io::Error::other(format!(
            "unexpected Asset reply: {other:?}"
        ))),
    }
}

pub fn cli_create_group_pledge(
    wallet_path: &WalletFile,
    beneficiary_str: &str,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let beneficiary = cli_resolve_pocket_address(beneficiary_str, node_addr)?;
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_group_pledge_create(
        &crate::cli_chain(),
        &seed,
        &beneficiary,
        title,
        goal_amount,
        deadline_unix,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: title.trim().to_owned(),
            goal_amount,
            deadline_unix,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_join_group_pledge(
    wallet_path: &WalletFile,
    group_pledge_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    crate::co_pilot::gate(&seed, &crate::co_pilot::ShieldTo::nobody(), amount)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (backer, backer_pubkey, pledge_id, sig65) = sign_group_pledge_join(
        &crate::cli_chain(),
        &seed,
        &group_pledge_id,
        amount,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::JoinGroupPledge {
            pledge_id,
            group_pledge_id,
            backer,
            backer_pubkey,
            amount,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_finalize_group_pledge(
    group_pledge_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::FinalizeGroupPledge { group_pledge_id },
        DEFAULT_RPC_TIMEOUT,
    )
}
