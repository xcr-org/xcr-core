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


//! Liquidity pools and best-price swaps.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net_link::{LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, PriceFeedWireRecord};
use xcr_sdk::{sign_best_price_swap, sign_pool_liquidity};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::load_wallet_seed;

/// Adds or removes liquidity in a constant-product (`x * y = k`) liquidity pool.
pub fn cli_pool_liquidity(
    wallet_path: &WalletFile,
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_pool_liquidity_with_seed(
        &seed,
        is_remove,
        asset_id_hex,
        xcr_amount,
        units_or_lp_shares,
        salt,
        node_addr,
    )
}

pub fn cli_pool_liquidity_with_seed(
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        &crate::cli_chain(),
        seed,
        is_remove,
        &asset_id,
        xcr_amount,
        units_or_lp_shares,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PoolLiquidity {
            is_remove,
            tx_id,
            provider,
            provider_pubkey,
            asset_id,
            xcr_amount,
            asset_units_or_lp_shares: units_or_lp_shares,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Executes a best-price swap, comparing the liquidity pool (`x*y=k`) with the order book.
pub fn cli_best_price_swap(
    wallet_path: &WalletFile,
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_best_price_swap_with_seed(
        &seed,
        asset_id_hex,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        salt,
        node_addr,
    )
}

pub fn cli_best_price_swap_with_seed(
    seed: &[u8; 32],
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (trader, trader_pubkey, tx_id, sig65) = sign_best_price_swap(
        &crate::cli_chain(),
        seed,
        &asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BestPriceSwap {
            tx_id,
            trader,
            trader_pubkey,
            asset_id,
            is_buy_asset,
            amount_in_bits_or_units,
            min_out_units_or_bits,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Queries liquidity pools and reference prices (trimmed median of reports).
pub fn cli_get_pools_and_prices(
    node_addr: SocketAddr,
) -> io::Result<(Vec<LiquidityPoolWireRecord>, Vec<PriceFeedWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolsAndPrices,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds } => Ok((pools, feeds)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}
