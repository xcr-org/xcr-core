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


//! CredScript vault and limited-key commands.

use xcr_cli::{
    cli_build_inheritance_script,
    cli_issue_limited_key,
    cli_lock_script_vault, cli_session_revoke, cli_session_spend,
    cli_spend_inheritance_vault,
};
use xcr_crypto::domain_hash;
use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli script-inheritance`.
pub(crate) fn cmd_script_inheritance(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        pubkey_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    {
        let unlock_at = now_unix.saturating_add(timelock_secs);
        match cli_build_inheritance_script(&wallet_path, &pubkey_hex, unlock_at) {
            Ok((sh, uri)) => {
                println!("CredScript Hash (P2SH): {sh}");
                println!("Unlock Timestamp      : {unlock_at}");
                println!("CredScript Bytecode   : {uri}");
            }
            Err(e) => fail(&format!("script-inheritance failed: {e}")),
        }
    }
}

/// `xcr-cli script-lock`.
pub(crate) fn cmd_script_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        script_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SCRIPT_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_lock_script_vault(
            &wallet_path,
            &script_uri,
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
                println!("Vault Locked   : {accepted} ({message})");
                println!("Vault ID       : {contract_id}");
                println!("Locked Balance : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("script-lock failed: {e}")),
        }
    }
}

/// `xcr-cli script-spend`.
pub(crate) fn cmd_script_spend(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        contract_id_hex,
        script_uri,
        is_heir_role,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_spend_inheritance_vault(
            &wallet_path,
            &contract_id_hex,
            &script_uri,
            &recipient,
            resolved_amount(),
            is_heir_role,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Vault Spent    : {accepted} ({message})");
                println!("Vault ID       : {contract_id}");
                println!("Released       : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("script-spend failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-issue`.
pub(crate) fn cmd_limited_key_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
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
        let ent = domain_hash("XCR.CLI.SESS_ENT.V1", &[&os_ent]).0;
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_issue_limited_key(
            &wallet_path,
            resolved_amount(),
            Some(recipient.as_str()),
            exp,
            ent,
            node_addr,
        ) {
            Ok((sid, uri)) => {
                println!("Session ID     : {sid}");
                println!("Max Allowance  : {}", resolved_amount().format_symbolic());
                println!("Limited key URI: {uri}");
            }
            Err(e) => fail(&format!("limited-key-issue failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-pay`.
pub(crate) fn cmd_limited_key_pay(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        amount_override,
        chips,
        recipient,
        limited_key_uri,
        sponsor_wallet,
        passphrases,
        ..
    } = opts.clone();
    let sponsor = sponsor_wallet.map(|p| passphrases.other_wallet(p));
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SESS_SPEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_session_spend(
            &limited_key_uri,
            &recipient,
            resolved_amount(),
            sponsor.as_ref(),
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
                println!("Session Spend  : {accepted} ({message})");
                println!("Spend ID       : {contract_id}");
                println!("Paid Amount    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("limited-key-pay failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-revoke`.
pub(crate) fn cmd_limited_key_revoke(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        limited_key_uri,
        ..
    } = opts.clone();
    match cli_session_revoke(&wallet_path, &limited_key_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Session Revoked: {accepted} ({message})");
            println!("Session ID     : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("limited-key-revoke failed: {e}")),
    };
}
