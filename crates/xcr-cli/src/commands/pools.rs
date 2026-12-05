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


//! Liquidity-pool commands.

use xcr_cli::{
    cli_best_price_swap, cli_get_pools_and_prices,
    cli_pool_liquidity,
};
use xcr_crypto::domain_hash;
use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli liquidity-add`.
pub(crate) fn cmd_liquidity_add(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let is_rem = cmd == "liquidity-remove";
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POOL_LIQUIDITY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let xcr_arg = if is_rem {
            amount_override.unwrap_or(Amount::ZERO)
        } else {
            resolved_amount()
        };
        match cli_pool_liquidity(
            &wallet_path,
            is_rem,
            &contract_id_hex,
            xcr_arg,
            asset_supply,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Pool liquidity : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli swap`.
pub(crate) fn cmd_swap(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        dex_sell,
        min_out_units,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BEST_PRICE_SWAP.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let is_buy = !dex_sell;
        let amt_in = if is_buy {
            resolved_amount().bits()
        } else {
            asset_supply
        };
        match cli_best_price_swap(
            &wallet_path,
            &contract_id_hex,
            is_buy,
            amt_in,
            min_out_units,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Hybrid Router  : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("swap failed: {e}")),
        }
    }
}

/// `xcr-cli liquidity-list`.
pub(crate) fn cmd_liquidity_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    let cmd = opts.cmd.as_str();
    match cli_get_pools_and_prices(node_addr) {
        Ok((pools, feeds)) => {
            println!("Liquidity pools ({}):", pools.len());
            for (aid, ticker, rxcr, rast, lp) in pools {
                println!(
                    "  [{ticker}] reserve_xcr={} | reserve_asset={rast} | lp_shares={lp} | id={aid}",
                    rxcr.format_symbolic()
                );
            }
            println!("Reference prices ({}):", feeds.len());
            for (fid, med, cnt, ts) in feeds {
                println!(
                    "  [{fid}] median={}.{:06} | reporters={cnt} | updated={ts}",
                    med / 1_000_000,
                    med % 1_000_000
                );
            }
        }
        Err(e) => fail(&format!("{cmd} failed: {e}")),
    };
}
