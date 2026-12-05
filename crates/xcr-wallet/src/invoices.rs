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


//! Payment-request invoices and their QR codes.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use xcr_sdk::PaymentRequestUri;
use xcr_types::Amount;

use crate::stealth::{cli_publish_stealth_address, cli_stealth_address};

/// Builds a scannable `xcr:` merchant/peer Payment Request URI and terminal QR code for `wallet_path`.
///
/// The wallet's stealth address is published to `node_addr` and the request names its short
/// code (`xcrsid1_`), giving a small QR code any phone reads instantly. If no node can be
/// reached, the request carries the full address instead (a much denser code).
pub fn cli_create_invoice_qr(
    wallet_path: &WalletFile,
    amount: Amount,
    invoice: &str,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let target = match cli_publish_stealth_address(wallet_path, node_addr) {
        Ok(short_code) => short_code,
        Err(_) => cli_stealth_address(wallet_path)?.1,
    };
    let req = PaymentRequestUri::new(target)
        .with_amount(amount)
        .with_invoice(invoice)
        .with_memo(memo);
    let uri = req.to_uri();
    let qr = req
        .to_qr_code()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((uri, qr.to_terminal_unicode()))
}
