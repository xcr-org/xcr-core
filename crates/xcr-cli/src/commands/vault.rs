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


//! Safety-vault commands.

use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

pub(crate) fn cmd_vault_deposit(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let tl_ms = if opts.timelock_secs == 3_600 {
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        opts.timelock_secs.saturating_mul(1_000)
    };
    match xcr_cli::vault_cli::cli_vault_deposit(
        &opts.wallet_path,
        amount,
        tl_ms,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Deposit : {accepted} ({message})");
            println!("Amount               : {}", amount.format_symbolic());
            println!("Tx ID                : {contract_id}");
            println!("State Root           : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-deposit failed: {e}")),
    }
}

pub(crate) fn cmd_vault_withdraw(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    match xcr_cli::vault_cli::cli_vault_withdraw(
        &opts.wallet_path,
        Some(&opts.recipient),
        amount,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Withdrawal Queued : {accepted} ({message})");
            println!("Tx ID                          : {contract_id}");
            println!("State Root                     : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-withdraw failed: {e}")),
    }
}

pub(crate) fn cmd_vault_cancel(opts: &CliOpts) {
    match xcr_cli::vault_cli::cli_vault_cancel(
        &opts.wallet_path,
        opts.sub_id,
        opts.use_guardian,
        opts.now_unix,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Emergency Cancel : {accepted} ({message})");
            println!("Tx ID                         : {contract_id}");
            println!("State Root                    : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-cancel failed: {e}")),
    }
}

pub(crate) fn cmd_vault_status(opts: &CliOpts) {
    match xcr_cli::vault_cli::cli_vault_status(&opts.wallet_path, opts.node_addr) {
        Ok(info) => {
            println!("Owner Pocket         : {}", info.owner);
            println!("Safety Vault Balance : {}", info.balance.format_symbolic());
            println!("Timelock             : {} s", info.timelock_ms / 1_000);
            println!("WOTS+ Guardian Ready : {}", info.has_active_guardian);
            println!("Pending Withdrawals  : {}", info.pending.len());
            for (wid, dest, amt, unlock_ms) in &info.pending {
                let rem_s = unlock_ms.saturating_sub(info.now_ms) / 1_000;
                println!(
                    "  #{wid} -> {dest}: {} (unlocks in {rem_s}s)",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("vault-status failed: {e}")),
    }
}
