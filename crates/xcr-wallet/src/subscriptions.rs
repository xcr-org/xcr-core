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


//! Recurring subscription mandates stored with the wallet.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use xcr_net_link::NodeRpcResponse;
use xcr_sdk::{SubscriptionBook, SubscriptionMandate};
use xcr_types::{Amount, Hash32};

use crate::transfers::cli_send_bulletproof_payment_with_memo;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

/// Manages pull-free recurring subscriptions stored AEAD-encrypted in `<wallet>.subs`.
pub fn cli_list_subscriptions(wallet_path: &WalletFile) -> io::Result<Vec<SubscriptionMandate>> {
    let seed = load_wallet_seed(wallet_path)?;
    let book = SubscriptionBook::load(&cli_sidecar_path(wallet_path, "subs"), &seed);
    Ok(book.mandates().to_vec())
}

pub fn cli_add_subscription(
    wallet_path: &WalletFile,
    label: &str,
    recipient: &str,
    amount: Amount,
    interval_secs: u64,
    now_unix: u64,
) -> io::Result<u64> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let id = book.add_mandate(label, recipient, amount, interval_secs, now_unix);
    book.save(&sub_path, &seed)?;
    Ok(id)
}

pub fn cli_cancel_subscription(wallet_path: &WalletFile, id: u64) -> io::Result<bool> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let ok = book.cancel(id);
    if ok {
        book.save(&sub_path, &seed)?;
    }
    Ok(ok)
}

pub fn cli_run_due_subscriptions(
    wallet_path: &WalletFile,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<Vec<(u64, String, Amount, Hash32)>> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let due = book.due_mandates(now_unix);
    let mut paid = Vec::new();
    for m in due {
        let cycle_memo = format!(
            "SUB#{}: {} (Cycle #{})",
            m.id,
            m.label,
            m.completed_cycles + 1
        );
        if let Ok(NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        }) = cli_send_bulletproof_payment_with_memo(
            wallet_path,
            m.recipient.as_bytes(),
            m.amount,
            Amount::from_bits(500),
            &cycle_memo,
            node_addr,
        ) {
            book.mark_cycle_paid(m.id, now_unix);
            paid.push((m.id, m.label, m.amount, tx_id));
        }
    }
    if !paid.is_empty() {
        book.save(&sub_path, &seed)?;
    }
    Ok(paid)
}
