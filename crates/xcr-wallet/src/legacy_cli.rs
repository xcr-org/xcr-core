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


//! Multi-recipient heartbeat legacy splits. Living plans are never shown to beneficiaries.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::guardian::authorize_vault_recovery_with_pubkey;
use crate::node_rpc::rpc_call;
use crate::payments::PaymentsCtx;
use crate::pq_wallet::{
    cli_pool_legacy_sweep, export_legacy_sweep_key_with_seed, pool_spending_key,
};
use crate::{
    cli_resolve_pocket_address, cli_sidecar_path, resolve_recipient_destination,
};
use xcr_crypto::{StealthMetaAddress, os_random_16, os_random_32};
use xcr_net_link::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, LegacyStatusQueryWire, NodeRpcRequest, NodeRpcResponse,
};
use xcr_sdk::{
    EncryptedActivityLog, MAX_LEGACY_NOTE_TEXT_BYTES, build_direct_legacy_allocation,
    build_stealth_legacy_allocation, heartbeat_ping_digest, heir_escrow_claim_id,
    legacy_cancel_claim_digest, legacy_set_policy_digest, legacy_status_query_digest,
    scan_finalized_legacy_allocation, sign_held_payment_claim, sign_legacy_owner,
};
use xcr_types::{
    Address, Amount, EpochId, LEGACY_BPS_TOTAL, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
    MIN_BASE_FEE_BITS,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Most waves of one estate share a scan claims (`heir_escrow_claim_id`): a payout tops up the
/// first wave not yet claimed, so there is one more wave only for each earlier claim.
const MAX_HEIR_ESCROW_WAVES: u32 = 256;

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ============================================================================
// 2. Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)
// ============================================================================

/// Human-friendly specification of one Legacy beneficiary (spouse, child, friend, charity,
/// foundation, or organisation) before stealth blinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyRecipientSpec {
    pub recipient: String,
    /// Exact basis points (`1..=10_000`, where `10_000 == 100.00%`).
    pub share_bps: u16,
    /// Optional personal message (up to `512` UTF-8 bytes), encrypted exclusively for stealth
    /// recipients using ML-KEM-768 + ChaCha20-Poly1305 (`540` constant bytes on-chain).
    pub personal_note: String,
}

/// Parses a percentage string such as `"50"`, `"33.33"`, `"12.5%"`, or `"100.00"` into basis
/// points (`1..=10_000`).
pub fn parse_percent_to_bps(pct_str: &str) -> Result<u16, String> {
    let clean = pct_str.trim().trim_end_matches('%').trim();
    if clean.is_empty() {
        return Err("missing recipient percentage".to_owned());
    }
    let (whole_s, frac_s) = match clean.split_once('.') {
        Some((w, f)) => (w, f),
        None => (clean, ""),
    };
    if frac_s.len() > 2 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "percentage `{pct_str}` may have at most 2 decimal places (basis points, e.g. 33.33)"
        ));
    }
    if whole_s.is_empty() || !whole_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid percentage `{pct_str}`"));
    }
    let whole: u32 = whole_s
        .parse()
        .map_err(|_| format!("invalid percentage `{pct_str}`"))?;
    let frac: u32 = match frac_s.len() {
        0 => 0,
        1 => frac_s.parse::<u32>().unwrap() * 10,
        2 => frac_s.parse::<u32>().unwrap(),
        _ => unreachable!(),
    };
    let bps = whole.saturating_mul(100).saturating_add(frac);
    if !(1..=LEGACY_BPS_TOTAL as u32).contains(&bps) {
        return Err(format!(
            "each recipient percentage must be between 0.01% and 100.00% (got `{pct_str}`)"
        ));
    }
    Ok(bps as u16)
}

/// Splits one `recipient:percent[:note]` entry from the right so `address/private:…` recipients
/// keep their colons.
fn split_legacy_recipient_entry(entry: &str) -> Option<(&str, &str, &str)> {
    let mut parts3 = entry.rsplitn(3, ':');
    let last = parts3.next()?.trim();
    let mid = parts3.next()?.trim();
    if let Some(rec) = parts3.next().map(str::trim).filter(|s| !s.is_empty())
        && parse_percent_to_bps(mid).is_ok()
    {
        return Some((rec, mid, last));
    }
    let mut parts2 = entry.rsplitn(2, ':');
    let pct = parts2.next()?.trim();
    let rec = parts2.next().map(str::trim).filter(|s| !s.is_empty())?;
    parse_percent_to_bps(pct).ok()?;
    Some((rec, pct, ""))
}

/// Parses semicolon- or newline-separated beneficiary entries of the form:
/// `<recipient>:<percent>[:<optional personal message>]`
///
/// Example:
/// `"address/private:...:50:All my love forever;address/private:...:30:Build the workshop;charity_hex:20"`
pub fn parse_legacy_recipient_specs(raw: &str) -> Result<Vec<LegacyRecipientSpec>, String> {
    let mut specs = Vec::new();
    for entry in raw
        .split([';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // Recipients may contain `:` (`address/private:…`), so percent and note are split from
        // the right and the percent token is checked before accepting a three-part split.
        let (rec, pct_s, note) = split_legacy_recipient_entry(entry).ok_or_else(|| {
            format!("entry `{entry}` must specify `<recipient>:<percent>[:<optional note>]`")
        })?;
        if note.len() > MAX_LEGACY_NOTE_TEXT_BYTES {
            return Err(format!(
                "personal message for `{rec}` is {} bytes (maximum is {MAX_LEGACY_NOTE_TEXT_BYTES} UTF-8 bytes)",
                note.len()
            ));
        }
        let share_bps = parse_percent_to_bps(pct_s)?;
        specs.push(LegacyRecipientSpec {
            recipient: rec.to_owned(),
            share_bps,
            personal_note: note.to_owned(),
        });
    }
    if specs.is_empty() {
        return Err("add at least one recipient".to_owned());
    }
    if specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(format!(
            "at most {MAX_LEGACY_RECIPIENTS} recipients are supported in one Legacy Split plan"
        ));
    }
    let total_bps: u32 = specs.iter().map(|s| u32::from(s.share_bps)).sum();
    if total_bps != u32::from(LEGACY_BPS_TOTAL) {
        return Err(format!(
            "recipient percentages must add up to exactly 100.00% (currently {}.{:02}%)",
            total_bps / 100,
            total_bps % 100
        ));
    }
    Ok(specs)
}

/// Blinds each recipient into a [`LegacySplitPolicy`] and binds `pool_owner_commitment` from
/// `seed`'s private STARK `pq_pool` key so shielded pool notes sweep into the exact same split.
pub fn build_legacy_policy_from_specs(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    specs: &[LegacyRecipientSpec],
    inactivity_epochs: u64,
    grace_epochs: u64,
    deeds_recipient_index: u8,
    node: SocketAddr,
) -> io::Result<LegacySplitPolicy> {
    if specs.is_empty() || specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(bad_input("invalid Legacy Split recipient count"));
    }
    let owner = xcr_sdk::pocket_keypair(seed).address();
    let pool_owner_commitment = pool_spending_key(seed).legacy_pool_commitment();
    let mut allocations = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.recipient.trim();
        let maybe_stealth: Option<StealthMetaAddress> =
            if let Some(meta) = StealthMetaAddress::from_uri(trimmed) {
                Some(meta)
            } else if trimmed.starts_with('@')
                || trimmed.starts_with("xcrsid1_")
                || trimmed.contains('@')
            {
                let (meta, _, _) = resolve_recipient_destination(wallet_path_opt, trimmed, node)?;
                Some(meta)
            } else {
                None
            };
        if let Some(meta) = maybe_stealth {
            let alloc = build_stealth_legacy_allocation(
                &meta,
                spec.share_bps,
                &spec.personal_note,
                &os_random_32(),
            )
            .ok_or_else(|| bad_input("invalid stealth allocation parameters or personal note"))?;
            allocations.push(alloc);
        } else {
            if !spec.personal_note.is_empty() {
                return Err(bad_input(format!(
                    "recipient `{trimmed}` is a public Pocket address, not a stealth address (`address/private:...` or `@handle`): use their stealth address to attach an encrypted personal message"
                )));
            }
            let addr = cli_resolve_pocket_address(trimmed, node)?;
            let alloc = build_direct_legacy_allocation(addr, spec.share_bps)
                .ok_or_else(|| bad_input("invalid direct allocation share_bps"))?;
            allocations.push(alloc);
        }
    }
    let policy = LegacySplitPolicy {
        owner,
        allocations,
        inactivity_epochs,
        grace_epochs,
        deeds_recipient_index: deeds_recipient_index.min((specs.len() - 1) as u8),
        pool_owner_commitment,
    };
    Ok(policy)
}

/// Saves or clears (`policy == None`) the owner's Heartbeat Legacy Split plan on-chain.
pub fn set_legacy_policy_with_seed(
    seed: &[u8; 32],
    policy: Option<LegacySplitPolicy>,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let clear = policy.is_none();
    let salt = os_random_16();
    let tx_id = legacy_set_policy_digest(
        &crate::cli_chain(),
        &owner,
        clear,
        policy.as_ref(),
        fee,
        &salt,
    );
    let sig = sign_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            clear,
            policy,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// The node's current epoch, which signed Legacy requests name.
fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus response: {other:?}"),
        )),
    }
}

/// Fetches the metadata-only status of `seed`'s own Legacy Split plan (never recipient
/// ciphertexts), with a query signed by the owner for the node's current epoch: a node tells
/// nobody else whether a living account has a plan.
pub fn fetch_legacy_owner_status_with_seed(
    seed: &[u8; 32],
    node: SocketAddr,
) -> io::Result<LegacyOwnerStatusWire> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let digest = legacy_status_query_digest(&crate::cli_chain(), &owner, epoch);
    let sig = sign_legacy_owner(&mut kp, &digest);
    match rpc_call(
        node,
        &NodeRpcRequest::GetOwnLegacyStatus(LegacyStatusQueryWire {
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            sig,
        }),
        RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LegacyOwnerStatus(st) => Ok(st),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetOwnLegacyStatus response: {other:?}"),
        )),
    }
}

/// The epoch at which `owner`'s plan finalized, or `None` while it hasn't (or there is no
/// plan): read from the public list of finalized plans, the only thing a node tells anyone
/// but the owner.
pub fn fetch_finalized_legacy_epoch(owner: &Address, node: SocketAddr) -> io::Result<Option<u64>> {
    Ok(fetch_finalized_legacies(node)?
        .into_iter()
        .find(|e| e.deceased_owner == *owner)
        .map(|e| e.finalized_epoch))
}

/// Every finalized plan `node` lists, a page at a time (at most 4,096).
fn fetch_finalized_legacies(node: SocketAddr) -> io::Result<Vec<FinalizedLegacyEntryWire>> {
    let mut all_entries: Vec<FinalizedLegacyEntryWire> = Vec::new();
    let mut cursor = 0u32;
    loop {
        match rpc_call(
            node,
            &NodeRpcRequest::GetFinalizedLegacies {
                start_index: cursor,
            },
            RPC_TIMEOUT,
        )? {
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized,
                entries,
                ..
            } => {
                if entries.is_empty() {
                    break;
                }
                let page_len = entries.len();
                cursor = cursor.saturating_add(page_len as u32);
                all_entries.extend(entries);
                // A page may hold fewer entries than the most a page can (the node also
                // ends a page at a byte budget), so only the total says when to stop.
                if cursor >= total_finalized || all_entries.len() >= 4_096 {
                    break;
                }
            }
            NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected FinalizedLegacyPage response: {other:?}"),
                ));
            }
        }
    }
    Ok(all_entries)
}

/// Sends a zero-fee signed `HeartbeatPing` resetting `last_active_epoch` (and cancelling any
/// pending claim).
pub fn heartbeat_ping_with_seed(seed: &[u8; 32], node: SocketAddr) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let tx_id = heartbeat_ping_digest(&crate::cli_chain(), &owner, epoch, &salt);
    let sig = sign_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// 1-tap live owner (or WOTS+ Guardian) veto cancelling a pending Legacy claim during its grace
/// window with zero network fee.
pub fn cancel_legacy_claim_with_seed(
    seed: &[u8; 32],
    guardian_ctx: Option<&PaymentsCtx<'_>>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let is_guardian_wots = guardian_ctx.is_some();
    let tx_id =
        legacy_cancel_claim_digest(&crate::cli_chain(), &owner, is_guardian_wots, epoch, &salt);
    let (actor_pubkey, sig) = if let Some(ctx) = guardian_ctx {
        let (g_pk, g_sig) =
            authorize_vault_recovery_with_pubkey(ctx, tx_id.as_bytes()).map_err(bad_input)?;
        (g_pk, g_sig.to_bytes())
    } else {
        (kp.public_key(), sign_legacy_owner(&mut kp, &tx_id))
    };
    rpc_call(
        node,
        &NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id,
            owner,
            actor_pubkey,
            is_guardian_wots,
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// A finalized Legacy Split share addressed to this wallet, discovered *strictly after*
/// its plan finalized at an epoch seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredFinalizedLegacy {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub one_time_address: Address,
    pub share_bps: u16,
    pub personal_note: String,
    pub claimed_amount: Amount,
    pub claimed: bool,
}

/// Pages through **finalized** estates (`GetFinalizedLegacies { start_index }`),
/// trial-decrypts stealth allocations addressed to `seed`'s `StealthKeypair`, opens any 512-byte
/// encrypted personal message, and (when `claim_now == true`) claims any unclaimed stealth XCR
/// directly into `seed`'s Pocket! A share left to `seed`'s Pocket address waits in a held
/// payment while the heirs' claim window is open (`heir_escrow_claim_id`), and is claimed too.
/// Claiming is how an heir shows they are alive: shares nobody claims within the window go to
/// the heirs who did (`docs/LONG_TERM_SUSTAINABILITY.md` #19).
pub fn scan_and_optionally_claim_finalized_legacies_with_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    claim_now: bool,
    node: SocketAddr,
) -> io::Result<Vec<DiscoveredFinalizedLegacy>> {
    let pocket_kp = xcr_sdk::pocket_keypair(seed);
    let pocket_addr = pocket_kp.address();
    let stealth_kp = xcr_sdk::stealth_keypair(seed);

    let all_entries = fetch_finalized_legacies(node)?;

    let mut found = Vec::new();
    for entry in &all_entries {
        for (idx, alloc) in entry.allocations.iter().enumerate() {
            if alloc.kem_ciphertext.is_empty() && alloc.destination == pocket_addr {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                // Each wave in turn, until one that does not exist: one already claimed
                // answers as done, with nothing more to pay.
                for wave in 0..MAX_HEIR_ESCROW_WAVES {
                    if !claim_now {
                        break;
                    }
                    let claim_id = heir_escrow_claim_id(&entry.deceased_owner, idx, wave);
                    let (actor, actor_pubkey, _, sig65) =
                        sign_held_payment_claim(&crate::cli_chain(), seed, &claim_id);
                    let Ok(NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        amount,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                            claim_id,
                            actor,
                            actor_pubkey,
                            sig65,
                        },
                        RPC_TIMEOUT,
                    )
                    else {
                        break;
                    };
                    claimed_amount = claimed_amount.saturating_add(amount);
                    claimed = true;
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address: pocket_addr,
                    share_bps: alloc.share_bps,
                    personal_note: String::new(),
                    claimed_amount,
                    claimed,
                });
                continue;
            }
            if let Some((one_time_address, share_bps, kdf, personal_note)) =
                scan_finalized_legacy_allocation(&stealth_kp, alloc)
            {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                if claim_now {
                    let claim_sig =
                        stealth_kp.sign_claim(&crate::cli_chain(), &one_time_address, &pocket_addr);
                    if let Ok(NodeRpcResponse::StealthClaimReceipt {
                        accepted: true,
                        claimed_amount: amt,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimStealthUtxo {
                            one_time_address,
                            claimant_pocket: pocket_addr,
                            claimant_pubkey: pocket_kp.public_key(),
                            spend_pub: stealth_kp.meta_address().spend_pub,
                            kdf,
                            claim_signature: claim_sig,
                        },
                        RPC_TIMEOUT,
                    ) {
                        claimed_amount = amt;
                        claimed = true;
                        if let Some(wp) = wallet_path_opt {
                            let memo = if personal_note.is_empty() {
                                format!("Legacy gift ({}.{:02}%)", share_bps / 100, share_bps % 100)
                            } else {
                                format!(
                                    "Legacy gift ({}.{:02}%): {}",
                                    share_bps / 100,
                                    share_bps % 100,
                                    personal_note
                                )
                            };
                            EncryptedActivityLog::append_and_persist(
                                &cli_sidecar_path(wp, "history"),
                                seed,
                                "received",
                                amt,
                                one_time_address.short_hex(),
                                &memo,
                            );
                        }
                    }
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address,
                    share_bps,
                    personal_note,
                    claimed_amount,
                    claimed,
                });
            }
        }
    }
    Ok(found)
}

/// Exports `(owner_pocket_address, xcrlegacy1_...)` so an estate executor or family lawyer can
/// sweep private STARK shielded pool notes into the finalized `LegacySplitPolicy` router without
/// ever holding spend authority (`ask`).
pub fn export_executor_card(seed: &[u8; 32]) -> (Address, String) {
    export_legacy_sweep_key_with_seed(seed)
}

/// Sweeps all unspent shielded pool notes covered by `legacy_key_uri` (`xcrlegacy1_...`) into
/// `deceased_account`'s finalized `LegacySplitPolicy` percentage router.
pub fn sweep_legacy_pool(
    legacy_key_uri: &str,
    deceased_account: Address,
    node: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    cli_pool_legacy_sweep(legacy_key_uri, deceased_account, fee, node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_recipient_percentages_and_personal_messages() {
        let specs = parse_legacy_recipient_specs(
            "address/private:aaa:50:All my love forever; address/private:bbb:33.33:Build the workshop; 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:16.67%",
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].share_bps, 5_000);
        assert_eq!(specs[0].personal_note, "All my love forever");
        assert_eq!(specs[1].share_bps, 3_333);
        assert_eq!(specs[1].personal_note, "Build the workshop");
        assert_eq!(specs[2].share_bps, 1_667);
        assert_eq!(specs[2].personal_note, "");

        // Rejects splits that don't sum to 100.00%:
        let err = parse_legacy_recipient_specs("address/private:aaa:60;address/private:bbb:30")
            .unwrap_err();
        assert!(err.contains("100.00%"), "{err}");
    }
}
