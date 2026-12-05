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


//! Multi-payout and split-bill commands.

use xcr_cli::{
    cli_send_multi_payout, cli_split_bill_invoices,
};
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli pay-multi`.
pub(crate) fn cmd_pay_multi(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        batch_spec,
        ..
    } = opts.clone();
    {
        if batch_spec.trim().is_empty() {
            fail("pass `--batch \"dest1:4.50:Coffee,dest2:0.50:Tip\"`");
        }
        match cli_send_multi_payout(&wallet_path, &batch_spec, node_addr) {
            Ok(legs) => {
                println!("Batch Settled ({} recipients):", legs.len());
                for (idx, (dest, amt, tid, rtt)) in legs.iter().enumerate() {
                    println!(
                        "  {:>2}. {:<22} | {:<16} | {rtt:>3} ms | tx={tid}",
                        idx + 1,
                        dest,
                        amt.format_symbolic()
                    );
                }
            }
            Err(e) => fail(&format!("pay-multi failed: {e}")),
        }
    }
}

/// `xcr-cli split-bill`.
pub(crate) fn cmd_split_bill(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        memo,
        split_ways,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_split_bill_invoices(&wallet_path, resolved_amount(), split_ways, &memo) {
            Ok(items) => {
                println!(
                    "Split {} across {split_ways} shares:",
                    resolved_amount().format_symbolic()
                );
                for (idx, amt, uri) in items {
                    println!("  Share #{idx}: {} -> {uri}", amt.format_symbolic());
                }
            }
            Err(e) => fail(&format!("split-bill failed: {e}")),
        }
    }
}
