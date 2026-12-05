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


//! Token and group-pledge commands.

use xcr_cli::{
    cli_create_group_pledge, cli_finalize_group_pledge, cli_issue_token, cli_join_group_pledge, cli_list_tokens, cli_send_token,
};
use xcr_crypto::domain_hash;
use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli token-issue`.
pub(crate) fn cmd_token_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        asset_ticker,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_ISSUE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_issue_token(&wallet_path, &asset_ticker, asset_supply, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Asset Minted   : {accepted} ({message})");
                println!("Asset ID       : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-issue failed: {e}")),
        }
    }
}

/// `xcr-cli token-send`.
pub(crate) fn cmd_token_send(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_SEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_send_token(
            &wallet_path,
            &contract_id_hex,
            &recipient,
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
                println!("Asset Sent     : {accepted} ({message})");
                println!("Transfer ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-send failed: {e}")),
        }
    }
}

/// `xcr-cli token-list`.
pub(crate) fn cmd_token_list(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let w_opt = wallet_path.exists().then_some(&wallet_path);
        match cli_list_tokens(w_opt, node_addr) {
            Ok(list) => {
                println!("Native Bearer Multi-Assets ({} assets):", list.len());
                for (aid, ticker, sup, dec, bal) in list {
                    println!(
                        "  {ticker:<12} | balance={bal:<8} / supply={sup:<8} (dec={dec}) | id={aid}"
                    );
                }
            }
            Err(e) => fail(&format!("token-list failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-create`.
pub(crate) fn cmd_group_pledge_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CAMP_NEW.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_group_pledge(
            &wallet_path,
            &recipient,
            &sub_label,
            resolved_amount(),
            dl,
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
                println!("GroupPledge Open  : {accepted} ({message})");
                println!("GroupPledge ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("group-pledge-create failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-join`.
pub(crate) fn cmd_group_pledge_join(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CAMP_PLEDGE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_join_group_pledge(
            &wallet_path,
            &contract_id_hex,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Pledge Accepted: {accepted} ({message})");
                println!("GroupPledge ID    : {contract_id}");
                println!("Total Pledged  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("group-pledge-join failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-finalize`.
pub(crate) fn cmd_group_pledge_finalize(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_finalize_group_pledge(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("GroupPledge Closed: {accepted} ({message})");
            println!("GroupPledge ID    : {contract_id}");
            println!("Settled Amount : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("group-pledge-finalize failed: {e}")),
    };
}
