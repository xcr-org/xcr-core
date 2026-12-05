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

use super::*;
use xcr_storage::WalRecord;
use xcr_types::{Amount, Hash32};
use xcr_contracts::vault::sign_guardian_cancel;
use xcr_crypto::{EphemeralLeafStore, Keypair, SignatureScheme};
use xcr_storage::StoredGuardianKey;
use xcr_types::{MIN_BASE_FEE_BITS, PocketState};

fn temp_ledger(tag: &str) -> (std::path::PathBuf, PersistentLedger) {
    let dir = std::env::temp_dir().join(format!("xcr_vault_legacy_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    (dir, ledger)
}

fn sign_hybrid(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    xcr_contracts::vault::sign_vault_owner(kp, digest)
}

#[test]
fn safety_vault_deposit_queue_and_wots_guardian_emergency_cancel_conserve_supply() {
    let (dir, mut ledger) = temp_ledger("vault_wots");
    let rules = crate::test_genesis_rules();
    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let thief_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
    let mut guardian_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x33; 32]);
    let mut leaf_store = EphemeralLeafStore::default();

    let minted = Amount::from_credits(1_000).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: PocketState::new(minted, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: thief_kp.address(),
            public_key: thief_kp.public_key(),
            state: PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertGuardianKey {
            tx_id: Hash32([0x99; 32]),
            key: StoredGuardianKey {
                owner: owner_kp.address(),
                generation: 1,
                root: guardian_kp.public_key().merkle_root,
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        })
        .unwrap();

    let mut fees = 0i64;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    // 1. Deposit 800 XCR into Safety Vault (even though Pocket daily_limit is 25 XCR!).
    let dep_amt = Amount::from_credits(800).unwrap();
    let dep_salt = [1u8; 16];
    let dep_id = vault_deposit_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        dep_amt,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &dep_salt,
    );
    let (_, m1, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: dep_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            amount: dep_amt,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            salt: dep_salt,
            sig: sign_hybrid(&mut owner_kp, &dep_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_000,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m1);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);

    // 2. Queue a 500 XCR withdrawal to thief_kp.
    let q_amt = Amount::from_credits(500).unwrap();
    let q_salt = [2u8; 16];
    let q_id = vault_queue_withdrawal_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        &thief_kp.address(),
        q_amt,
        fee,
        &q_salt,
    );
    let (_, m2, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id: q_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            destination: thief_kp.address(),
            amount: q_amt,
            fee,
            salt: q_salt,
            sig: sign_hybrid(&mut owner_kp, &q_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_010,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m2);
    assert_eq!(
        ledger.vaults[&owner_kp.address()].balance,
        Amount::from_credits(300).unwrap()
    );
    assert_eq!(ledger.vaults[&owner_kp.address()].pending.len(), 1);

    // 3. WOTS+ Guardian key emergency-cancels withdrawal #1 with 0 fee!
    let c_salt = [3u8; 16];
    let c_id =
        vault_emergency_cancel_digest(&crate::test_chain(), &owner_kp.address(), 1, true, &c_salt);
    let (g_pk, g_sig) = sign_guardian_cancel(&mut guardian_kp, &mut leaf_store, &c_id).unwrap();
    let (_, m3, _) = execute_vault_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: c_id,
            owner: owner_kp.address(),
            withdrawal_id: 1,
            actor_pubkey: g_pk,
            is_guardian_wots: true,
            salt: c_salt,
            sig: g_sig,
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_020,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m3);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);
    assert!(ledger.vaults[&owner_kp.address()].pending.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}
