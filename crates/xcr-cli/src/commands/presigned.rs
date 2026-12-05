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


//! Presigned-transfer commands.

use xcr_cli::{
    cli_presigned_broadcast, cli_presigned_prepare, cli_presigned_prepare_not_before,
};
use xcr_net_link::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli presigned-prepare`.
pub(crate) fn cmd_presigned_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        not_before_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    // With `--not-before <unix seconds>` the transfer is one no node accepts before that time.
    let prepared = match not_before_unix {
        Some(not_before) => cli_presigned_prepare_not_before(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            not_before,
            node_addr,
        ),
        None => cli_presigned_prepare(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ),
    };
    match prepared {
        Ok(uri) => println!("Unsigned pre-signed transfer: {uri}"),
        Err(e) => fail(&format!("presigned-prepare failed: {e}")),
    }
}

/// `xcr-cli presigned-broadcast`.
pub(crate) fn cmd_presigned_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        unsigned_uri,
        signed_uri,
        ..
    } = opts.clone();
    match cli_presigned_broadcast(&unsigned_uri, &signed_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Pre-signed transfer settled: {accepted} ({message})");
            println!("Paid Amount    : {}", amount.format_symbolic());
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("presigned-broadcast failed: {e}")),
    };
}
