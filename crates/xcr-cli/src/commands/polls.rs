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


//! Poll commands.


use xcr_cli::{
    cli_create_poll, cli_list_polls, cli_poll_delegate, cli_poll_vote,
};
use xcr_crypto::domain_hash;
use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli poll-create`.
pub(crate) fn cmd_poll_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        sub_label,
        timelock_secs,
        param_key,
        param_value,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_CREATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_poll(
            &wallet_path,
            &sub_label,
            &param_key,
            param_value,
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
                println!("Proposal Open  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-create failed: {e}")),
        }
    }
}

/// `xcr-cli poll-delegate`.
pub(crate) fn cmd_poll_delegate(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_DELEGATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_poll_delegate(&wallet_path, &recipient, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("delegate Delegated : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-delegate failed: {e}")),
        }
    }
}

/// `xcr-cli poll-vote`.
pub(crate) fn cmd_poll_vote(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        vote_choice,
        ..
    } = opts.clone();
    {
        match cli_poll_vote(&wallet_path, &contract_id_hex, &vote_choice, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Vote Recorded  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-vote failed: {e}")),
        }
    }
}

/// `xcr-cli poll-list`.
pub(crate) fn cmd_poll_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_polls(node_addr) {
        Ok((delegates, props)) => {
            println!(
                "Polls, advisory only ({delegates} active delegate(s), {} poll(s)):",
                props.len()
            );
            for (pid, title, pkey, pval, yes_b, no_b, abs_b, _dl) in props {
                println!(
                    "  `{title}` [{pkey}={pval}] | YES={} | NO={} | ABSTAIN={} | id={pid}",
                    Amount::from_bits(yes_b).format_symbolic(),
                    Amount::from_bits(no_b).format_symbolic(),
                    Amount::from_bits(abs_b).format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("poll-list failed: {e}")),
    };
}
