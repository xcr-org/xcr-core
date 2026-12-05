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


//! On-chain safety vaults and the Bitcoin header-chain genesis proof.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};

use crate::guardian::authorize_vault_recovery_with_pubkey;
use crate::node_rpc::rpc_call;
use crate::payments::PaymentsCtx;
use crate::wallet_file::WalletFile;
use crate::{cli_resolve_pocket_address, cli_sidecar_path, load_wallet_seed};
use xcr_crypto::os_random_16;
use xcr_net_link::{
    NodeRpcRequest, NodeRpcResponse, VaultCancelWire, VaultDepositWire, VaultInfoWire,
    VaultQueueWire,
};
use xcr_sdk::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, EncryptedActivityLog, hex_decode, sign_vault_owner,
    vault_deposit_digest, vault_emergency_cancel_digest, vault_queue_withdrawal_digest,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Most waves of one estate share a scan claims (`heir_escrow_claim_id`): a payout tops up the

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ============================================================================
// 1. On-Chain Safety Vault (`VaultState` + WOTS+ Guardian Emergency Cancel)
// ============================================================================

/// Queries the live on-chain `VaultState` for `owner`.
pub fn fetch_vault_state(node: SocketAddr, owner: &Address) -> io::Result<VaultInfoWire> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetVaultState { owner: *owner },
        RPC_TIMEOUT,
    )? {
        NodeRpcResponse::VaultInfo(info) => Ok(info),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetVaultState response: {other:?}"),
        )),
    }
}

pub fn cli_vault_status(wallet_path: &WalletFile, node: SocketAddr) -> io::Result<VaultInfoWire> {
    let seed = load_wallet_seed(wallet_path)?;
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    fetch_vault_state(node, &owner)
}

/// Deposits `amount` from `seed`'s Spending Pocket into its on-chain Safety Vault.
pub fn vault_deposit_with_seed(
    seed: &[u8; 32],
    amount: Amount,
    timelock_ms: u64,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let tl = if timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        timelock_ms
    };
    let salt = os_random_16();
    let tx_id = vault_deposit_digest(&crate::cli_chain(), &owner, amount, tl, fee, &salt);
    let sig = sign_vault_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            amount,
            timelock_ms: tl,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_deposit(
    wallet_path: &WalletFile,
    amount: Amount,
    timelock_ms: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let resp = vault_deposit_with_seed(&seed, amount, timelock_ms, fee, node)?;
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &resp
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &seed,
            "moved_out",
            amount,
            contract_id.to_hex(),
            "Safety Vault deposit",
        );
    }
    Ok(resp)
}

/// Queues a time-locked withdrawal of `amount` from `seed`'s Safety Vault to `destination`.
pub fn vault_queue_withdrawal_with_seed(
    seed: &[u8; 32],
    destination: Address,
    amount: Amount,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let salt = os_random_16();
    let tx_id = vault_queue_withdrawal_digest(
        &crate::cli_chain(),
        &owner,
        &destination,
        amount,
        fee,
        &salt,
    );
    let sig = sign_vault_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            destination,
            amount,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_withdraw(
    wallet_path: &WalletFile,
    destination_opt: Option<&str>,
    amount: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let self_addr = xcr_sdk::pocket_keypair(&seed).address();
    let destination = match destination_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dest) if dest != "merchant-default" => cli_resolve_pocket_address(dest, node)?,
        _ => self_addr,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    vault_queue_withdrawal_with_seed(&seed, destination, amount, fee, node)
}

/// Immediately cancels queued withdrawal `withdrawal_id` (zero network fee!), signed either by
/// the device's WOTS+ Guardian key (`guardian_ctx: Some(...)`) OR by the owner's hybrid account key.
pub fn vault_emergency_cancel_with_seed(
    seed: &[u8; 32],
    withdrawal_id: u64,
    guardian_ctx: Option<&PaymentsCtx<'_>>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let salt = os_random_16();
    let is_guardian_wots = guardian_ctx.is_some();
    let tx_id = vault_emergency_cancel_digest(
        &crate::cli_chain(),
        &owner,
        withdrawal_id,
        is_guardian_wots,
        &salt,
    );
    let (actor_pubkey, sig) = if let Some(ctx) = guardian_ctx {
        let (g_pk, g_sig) =
            authorize_vault_recovery_with_pubkey(ctx, tx_id.as_bytes()).map_err(bad_input)?;
        (g_pk, g_sig.to_bytes())
    } else {
        (kp.public_key(), sign_vault_owner(&mut kp, &tx_id))
    };
    rpc_call(
        node,
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id,
            owner,
            withdrawal_id,
            actor_pubkey,
            is_guardian_wots,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_cancel(
    wallet_path: &WalletFile,
    withdrawal_id: u64,
    use_guardian_wots: bool,
    now_unix: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    if use_guardian_wots {
        let dir = wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let net_tag = match crate::cli_network() {
            xcr_consensus::NetworkProfile::Mainnet => "mainnet",
            xcr_consensus::NetworkProfile::TestnetBeta => "practice",
            xcr_consensus::NetworkProfile::LocalDevnet => "devnet",
        };
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node,
            dir,
            network: net_tag,
            now_unix,
        };
        vault_emergency_cancel_with_seed(&seed, withdrawal_id, Some(&ctx), node)
    } else {
        vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, node)
    }
}

// ============================================================================
// 3. Bitcoin Header-Chain Genesis Proof (`UnlockGenesisWithHeaders`)
// ============================================================================

/// Splits raw bytes into the 80-byte Bitcoin headers of a genesis proof, refusing anything that
/// is not a whole number of headers within the proof's size limits.
fn genesis_header_chain_from_bytes(raw: &[u8]) -> io::Result<Vec<[u8; 80]>> {
    let (headers, rest) = raw.as_chunks::<80>();
    if !rest.is_empty() {
        return Err(bad_input(format!(
            "Bitcoin header chain must be a whole number of 80-byte headers, got {} bytes",
            raw.len()
        )));
    }
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&headers.len()) {
        return Err(bad_input(format!(
            "Bitcoin header chain must hold {MIN_GENESIS_CHAIN_HEADERS} to {MAX_GENESIS_CHAIN_HEADERS} headers (every header from the block after the pinned checkpoint up to the 6th confirmation of the first block of 2027), got {}",
            headers.len()
        )));
    }
    Ok(headers.to_vec())
}

/// Parses a genesis proof written as hexadecimal: the 80-byte Bitcoin headers back to back, 160
/// hex characters each, starting with the block after the release's pinned checkpoint. Spaces
/// and line breaks between headers are ignored.
pub fn parse_genesis_header_chain_hex(headers_hex: &str) -> io::Result<Vec<[u8; 80]>> {
    let compact: String = headers_hex.split_whitespace().collect();
    // Checked before decoding so an oversized argument is refused without being parsed.
    if compact.len() > 2 * 80 * MAX_GENESIS_CHAIN_HEADERS {
        return Err(bad_input(format!(
            "Bitcoin header chain is too long: at most {MAX_GENESIS_CHAIN_HEADERS} headers ({} hex characters)",
            2 * 80 * MAX_GENESIS_CHAIN_HEADERS
        )));
    }
    let raw = hex_decode(&compact).ok_or_else(|| {
        bad_input("Bitcoin header chain must be hexadecimal, 160 characters per header")
    })?;
    genesis_header_chain_from_bytes(&raw)
}

/// Reads a genesis proof from a file: either the raw headers (the node's own
/// `genesis_headers.bin`) or the same bytes as hexadecimal text.
pub fn read_genesis_header_chain_file(path: &Path) -> io::Result<Vec<[u8; 80]>> {
    let len = std::fs::metadata(path)?.len();
    // Hex text with a line break after every header is the largest form accepted.
    if len > (2 * 80 + 2) as u64 * MAX_GENESIS_CHAIN_HEADERS as u64 {
        return Err(bad_input(format!(
            "{} is too large to be a Bitcoin header chain of at most {MAX_GENESIS_CHAIN_HEADERS} headers",
            path.display()
        )));
    }
    let raw = std::fs::read(path)?;
    match std::str::from_utf8(&raw) {
        Ok(text)
            if text
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace()) =>
        {
            parse_genesis_header_chain_hex(text)
        }
        _ => genesis_header_chain_from_bytes(&raw),
    }
}

/// Submits `UnlockGenesisWithHeaders` to `node`. The node verifies the chain against the
/// checkpoint compiled into it; nothing the caller sends can change that.
pub fn unlock_genesis_with_headers(
    headers: Vec<[u8; 80]>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    // The node would not even decode a chain outside the size limits; say so here instead.
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&headers.len()) {
        return Err(bad_input(format!(
            "Bitcoin header chain must hold {MIN_GENESIS_CHAIN_HEADERS} to {MAX_GENESIS_CHAIN_HEADERS} headers, got {}",
            headers.len()
        )));
    }
    let req = crate::wrap_admin_rpc(node, NodeRpcRequest::UnlockGenesisWithHeaders { headers })?;
    rpc_call(node, &req, RPC_TIMEOUT)
}

/// Parses `headers_hex` ([`parse_genesis_header_chain_hex`]) and submits it to `node`.
pub fn unlock_genesis_with_headers_hex(
    headers_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    unlock_genesis_with_headers(parse_genesis_header_chain_hex(headers_hex)?, node)
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn genesis_header_chain_input_is_bounded_and_the_old_header_pair_is_refused() {
        let hex_of = |n: usize| "ab".repeat(80 * n);

        assert_eq!(
            parse_genesis_header_chain_hex(&hex_of(MIN_GENESIS_CHAIN_HEADERS))
                .unwrap()
                .len(),
            MIN_GENESIS_CHAIN_HEADERS
        );
        assert_eq!(
            parse_genesis_header_chain_hex(&hex_of(MAX_GENESIS_CHAIN_HEADERS))
                .unwrap()
                .len(),
            MAX_GENESIS_CHAIN_HEADERS
        );
        // One header per line, as an operator would paste it.
        let lines = vec!["cd".repeat(80); 9].join("\n");
        assert_eq!(
            parse_genesis_header_chain_hex(&lines).unwrap(),
            vec![[0xcd; 80]; 9]
        );

        // The 320-character parent+child pair of the old command, and other short input.
        for n in [0, 1, 2, MIN_GENESIS_CHAIN_HEADERS - 1] {
            assert!(
                parse_genesis_header_chain_hex(&hex_of(n)).is_err(),
                "{n} headers"
            );
        }
        assert!(parse_genesis_header_chain_hex(&hex_of(MAX_GENESIS_CHAIN_HEADERS + 1)).is_err());
        assert!(parse_genesis_header_chain_hex(&"ab".repeat(80 * 8 + 1)).is_err());
        assert!(parse_genesis_header_chain_hex(&"zz".repeat(80 * 8)).is_err());
        assert!(parse_genesis_header_chain_hex(&"a".repeat(10_000_000)).is_err());

        // Files: raw headers or hex text, with the same limits.
        let dir =
            std::env::temp_dir().join(format!("xcr_genesis_chain_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let raw_path = dir.join("genesis_headers.bin");
        std::fs::write(&raw_path, vec![0x9c; 80 * 10]).unwrap();
        assert_eq!(
            read_genesis_header_chain_file(&raw_path).unwrap(),
            vec![[0x9c; 80]; 10]
        );
        let hex_path = dir.join("headers.hex");
        std::fs::write(&hex_path, format!("{lines}\n")).unwrap();
        assert_eq!(
            read_genesis_header_chain_file(&hex_path).unwrap(),
            vec![[0xcd; 80]; 9]
        );
        std::fs::write(&raw_path, vec![0x9c; 160]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 80 * 10 + 1]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 80 * (MAX_GENESIS_CHAIN_HEADERS + 1)]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 4 * 80 * MAX_GENESIS_CHAIN_HEADERS]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        assert!(read_genesis_header_chain_file(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
