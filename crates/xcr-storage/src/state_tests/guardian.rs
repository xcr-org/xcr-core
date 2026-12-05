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

//! Guardian keys through the ledger store.

use xcr_state::WalRecord;
use xcr_types::{Address, Hash32};

use crate::*;

fn temp_wal(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr-storage-guardian-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

fn record() -> WalRecord {
    WalRecord::UpsertGuardianKey {
        tx_id: Hash32([1; 32]),
        key: StoredGuardianKey {
            owner: Address::from_bytes([2; 32]),
            generation: 1,
            root: Hash32([3; 32]),
            active_from_unix: 1_900_000_000,
            previous_root: Hash32::ZERO,
        },
    }
}

#[test]
fn records_round_trip_and_survive_a_restart() {
    let rec = record();
    let bytes = rec.to_tagged_bytes();
    assert_eq!(WalRecord::from_tagged_bytes(&bytes), Some(rec.clone()));
    assert!(WalRecord::from_tagged_bytes(&bytes[..bytes.len() - 1]).is_none());

    let path = temp_wal("restart");
    let root = {
        let mut ledger = PersistentLedger::open(&path).unwrap();
        let before = ledger.state_merkle_root();
        ledger.append(rec).unwrap();
        let after = ledger.state_merkle_root();
        assert_ne!(before, after, "guardian keys are part of the state");
        assert_eq!(
            ledger
                .guardian_key(&Address::from_bytes([2; 32]))
                .unwrap()
                .root,
            Hash32([3; 32])
        );
        after
    };
    let reopened = PersistentLedger::open(&path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
}
