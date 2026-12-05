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


//! All-or-nothing bundles.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{BundleOp, parse_decimal_xcr, sign_bundle};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::{decode_hex32_cli, invalid_input};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Parses `--batch "xcr:<to>:<dec>;asset:<aid>:<to>:<units>;buy:<aid>:<units>:<max_price>;sell:<aid>:<units>:<min_price>"`.
pub fn cli_execute_bundle(
    wallet_path: &WalletFile,
    spec: &str,
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let mut ops = Vec::new();
    for part in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let segs: Vec<&str> = part.split(':').collect();
        match segs.first().copied() {
            Some("xcr") if segs.len() == 3 => {
                let to = cli_resolve_pocket_address(segs[1], node_addr)?;
                let amt = parse_decimal_xcr(segs[2]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid xcr batch amount")
                })?;
                ops.push(BundleOp::TransferXcr { to, amount: amt });
            }
            Some("asset") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let to = cli_resolve_pocket_address(segs[2], node_addr)?;
                let units: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch units")
                })?;
                ops.push(BundleOp::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                });
            }
            Some("buy") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let max_p: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid max_price_bits")
                })?;
                ops.push(BundleOp::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: max_p,
                });
            }
            Some("sell") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let min_p: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid min_price_bits")
                })?;
                ops.push(BundleOp::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: min_p,
                });
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unrecognized Bundle op `{part}`"),
                ));
            }
        }
    }
    cli_execute_bundle_ops_with_seed(&seed, &ops, max_xcr_debit, salt, node_addr)
}

/// Signs and submits a bundle built in an app: resolves each step's recipient (`@handle`
/// or `address:…`) to its Pocket, then signs the steps in order with `max_xcr_debit`, which the
/// apps take from `xcr_sdk::check_bundle`.
pub fn cli_run_bundle_steps_with_seed(
    seed: &[u8; 32],
    steps: &[xcr_sdk::BundleStep],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ops = Vec::with_capacity(steps.len());
    for (i, s) in steps.iter().enumerate() {
        let to = match s.recipient() {
            Some(r) => Some(
                cli_resolve_pocket_address(r, node_addr)
                    .map_err(|e| io::Error::new(e.kind(), format!("step {}: {e}", i + 1)))?,
            ),
            None => None,
        };
        ops.push(
            s.to_op(to)
                .ok_or_else(|| invalid_input("step is missing its recipient"))?,
        );
    }
    cli_execute_bundle_ops_with_seed(seed, &ops, max_xcr_debit, salt, node_addr)
}

/// Signs `ops` as one all-or-nothing bundle and submits it.
pub fn cli_execute_bundle_ops_with_seed(
    seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    for op in ops {
        if let BundleOp::TransferXcr { to, amount } = op {
            crate::co_pilot::gate(seed, &crate::co_pilot::ShieldTo::address(*to), *amount)?;
        }
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, ops_bytes, batch_id, sig65) =
        sign_bundle(&crate::cli_chain(), seed, ops, max_xcr_debit, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteBundle {
            batch_id,
            sender,
            sender_pubkey,
            ops_bytes,
            max_xcr_debit,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
