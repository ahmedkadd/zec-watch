use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use orchard::{
    keys::PreparedIncomingViewingKey,
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{
        CompactAction as OrchardCompactAction, OrchardDomain, COMPACT_NOTE_SIZE,
        ENC_CIPHERTEXT_SIZE,
    },
};
use tonic::Request;
use zcash_note_encryption::{
    note_bytes::NoteBytesData, try_compact_note_decryption, try_note_decryption, EphemeralKeyBytes,
    ShieldedOutput,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkType, MAIN_NETWORK, TEST_NETWORK};

use crate::keys::{encode_receiver, OrchardKeyMaterial};
use crate::memo::{
    emit_memo_output, format_memo, format_txid, NoteStore, OrderStore, RecoveredMemo,
};
use crate::rpc::walletrpc::{
    BlockId, BlockRange, CompactBlock, CompactOrchardAction, RawTransaction,
};
use crate::rpc::{fetch_full_transaction, fetch_latest_height, LightwalletdClient};

const DEFAULT_SCAN_LENGTH: u64 = 500;
const FOLLOW_POLL_INTERVAL: Duration = Duration::from_secs(10);

pub struct ScanConfig {
    pub min_confirms: u64,
    pub verbose: bool,
    pub json: bool,
    /// When false (default), compact Orchard actions are trial-decrypted locally first and
    /// `GetTransaction` is only called for matched txids. Set true to fetch every Orchard tx
    /// (higher bandwidth, avoids revealing matched txids to an untrusted lightwalletd).
    pub fetch_all: bool,
    pub note_store: Arc<NoteStore>,
    pub order_store: Arc<OrderStore>,
}

#[derive(Default)]
pub struct ScanStats {
    pub blocks_scanned: u64,
    pub txs_with_orchard: u64,
    pub orchard_actions_total: u64,
    pub orchard_actions_compact_only: u64,
    pub orchard_compact_matches: u64,
    pub orchard_actions_full: u64,
    pub memos_recovered: u64,
    pub full_tx_candidates: Vec<CandidateTx>,
    full_tx_seen: HashSet<Vec<u8>>,
    pub full_tx_processed: u64,
    pub full_tx_parsed: u64,
    pub full_tx_parse_failures: u64,
    pub full_tx_fetch_errors: u64,
    pub memos_recovered_full: u64,
}

#[derive(Clone)]
pub struct CandidateTx {
    pub height: u64,
    pub txid_le: Vec<u8>,
}

impl ScanStats {
    fn queue_full_tx(&mut self, height: u64, txid_le: &[u8]) {
        if self.full_tx_seen.insert(txid_le.to_vec()) {
            self.full_tx_candidates.push(CandidateTx {
                height,
                txid_le: txid_le.to_vec(),
            });
        }
    }

    pub fn print_summary(&self) {
        eprintln!("scan summary:");
        eprintln!("  blocks_scanned = {}", self.blocks_scanned);
        eprintln!("  txs_with_orchard_actions = {}", self.txs_with_orchard);
        eprintln!("  orchard_actions_total = {}", self.orchard_actions_total);
        eprintln!(
            "  orchard_actions_compact_only = {}",
            self.orchard_actions_compact_only
        );
        eprintln!(
            "  orchard_compact_matches = {}",
            self.orchard_compact_matches
        );
        eprintln!(
            "  orchard_actions_full_ciphertext = {}",
            self.orchard_actions_full
        );
        eprintln!("  memos_recovered = {}", self.memos_recovered);
        eprintln!("  full_tx_candidates = {}", self.full_tx_candidates.len());
        eprintln!("  full_tx_processed = {}", self.full_tx_processed);
        eprintln!("  full_tx_parsed = {}", self.full_tx_parsed);
        eprintln!("  full_tx_parse_failures = {}", self.full_tx_parse_failures);
        eprintln!("  full_tx_fetch_errors = {}", self.full_tx_fetch_errors);
        eprintln!("  memos_recovered_full = {}", self.memos_recovered_full);
    }
}

pub async fn run_single_scan(
    client: &mut LightwalletdClient,
    key: &OrchardKeyMaterial,
    start: Option<u64>,
    end: Option<u64>,
    config: &ScanConfig,
) -> Result<()> {
    let (start_height, end_height) =
        resolve_scan_range(client, start, end, config.min_confirms).await?;
    if config.verbose {
        eprintln!(
            "scanning Orchard blocks {start_height}..={end_height} (min_confirms={})",
            config.min_confirms
        );
    }
    let mut stats = scan_compact_blocks(
        client,
        &key.prepared_ivk,
        key.network,
        start_height,
        end_height,
        config,
    )
    .await?;
    fetch_full_transactions(client, &key.prepared_ivk, key.network, &mut stats, config).await?;
    stats.print_summary();
    Ok(())
}

pub async fn run_following_scan(
    client: &mut LightwalletdClient,
    key: &OrchardKeyMaterial,
    start: Option<u64>,
    config: &ScanConfig,
) -> Result<()> {
    let (start_height, end_height) =
        resolve_scan_range(client, start, None, config.min_confirms).await?;
    let mut cursor = start_height;

    if config.verbose {
        eprintln!(
            "initial follow scan: blocks {start_height}..={end_height} (min_confirms={})",
            config.min_confirms
        );
    }

    let mut stats = scan_compact_blocks(
        client,
        &key.prepared_ivk,
        key.network,
        cursor,
        end_height,
        config,
    )
    .await?;
    fetch_full_transactions(client, &key.prepared_ivk, key.network, &mut stats, config).await?;
    if config.verbose || stats.memos_recovered > 0 {
        stats.print_summary();
    }
    cursor = end_height.saturating_add(1);

    loop {
        let latest = fetch_latest_height(client).await?;
        let safe_end = latest.saturating_sub(config.min_confirms);

        if safe_end < cursor {
            if config.verbose {
                eprintln!(
                    "waiting for confirmed blocks (cursor={cursor}, latest={latest}, min_confirms={})",
                    config.min_confirms
                );
            }
            tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
            continue;
        }

        if config.verbose {
            eprintln!("follow scan: blocks {cursor}..={safe_end}");
        }

        let mut stats = scan_compact_blocks(
            client,
            &key.prepared_ivk,
            key.network,
            cursor,
            safe_end,
            config,
        )
        .await?;
        fetch_full_transactions(client, &key.prepared_ivk, key.network, &mut stats, config).await?;
        if config.verbose || stats.memos_recovered > 0 {
            stats.print_summary();
        }

        cursor = safe_end.saturating_add(1);
        tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
    }
}

async fn resolve_scan_range(
    client: &mut LightwalletdClient,
    start: Option<u64>,
    end: Option<u64>,
    min_confirms: u64,
) -> Result<(u64, u64)> {
    let end_height = match end {
        Some(value) => value,
        None => {
            let latest = fetch_latest_height(client).await?;
            latest
                .checked_sub(min_confirms)
                .ok_or_else(|| anyhow!("not enough confirmations at latest height {latest}"))?
        }
    };
    let start_height = start
        .unwrap_or_else(|| end_height.saturating_sub(DEFAULT_SCAN_LENGTH))
        .max(1);
    if start_height > end_height {
        return Err(anyhow!(
            "start height {start_height} exceeds end height {end_height}"
        ));
    }
    Ok((start_height, end_height))
}

async fn scan_compact_blocks(
    client: &mut LightwalletdClient,
    ivk: &PreparedIncomingViewingKey,
    network: NetworkType,
    start: u64,
    end: u64,
    config: &ScanConfig,
) -> Result<ScanStats> {
    let mut stats = ScanStats::default();
    let range = BlockRange {
        start: Some(BlockId {
            height: start,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: end,
            hash: vec![],
        }),
    };
    let mut stream = client
        .get_block_range(Request::new(range))
        .await?
        .into_inner();
    while let Some(block) = stream.message().await? {
        stats.blocks_scanned += 1;
        process_block(&block, ivk, network, config, &mut stats)?;
    }
    Ok(stats)
}

fn process_block(
    block: &CompactBlock,
    ivk: &PreparedIncomingViewingKey,
    network: NetworkType,
    config: &ScanConfig,
    stats: &mut ScanStats,
) -> Result<()> {
    let height = block.height;
    for tx in &block.vtx {
        let txid = format_txid(&tx.hash);
        if !tx.actions.is_empty() {
            stats.txs_with_orchard += 1;
        }
        let mut queued_candidate = false;

        for (idx, action) in tx.actions.iter().enumerate() {
            stats.orchard_actions_total += 1;
            let len = action.ciphertext.len();

            if len == COMPACT_NOTE_SIZE {
                stats.orchard_actions_compact_only += 1;
                if config.fetch_all {
                    if !queued_candidate {
                        stats.queue_full_tx(height, &tx.hash);
                        queued_candidate = true;
                    }
                    continue;
                }
                // Trial-decrypt the 52-byte compact ciphertext locally first so we only
                // request full transactions (for 512-byte memos) when a note matches our IVK.
                match parse_compact_orchard_action(action) {
                    Ok(compact) => {
                        let domain = OrchardDomain::for_compact_action(&compact);
                        if try_compact_note_decryption(&domain, ivk, &compact).is_some() {
                            stats.orchard_compact_matches += 1;
                            if config.verbose {
                                eprintln!(
                                    "  compact match: block {height} tx {txid} action #{idx} -> queuing full tx for memo"
                                );
                            }
                            if !queued_candidate {
                                stats.queue_full_tx(height, &tx.hash);
                                queued_candidate = true;
                            }
                        }
                    }
                    Err(err) if config.verbose => {
                        eprintln!(
                            "  skipping malformed compact Orchard action in tx {txid} #{idx}: {err}"
                        );
                    }
                    Err(_) => {}
                }
                continue;
            }

            if len == 0 {
                stats.orchard_actions_compact_only += 1;
                if config.fetch_all && !queued_candidate {
                    stats.queue_full_tx(height, &tx.hash);
                    queued_candidate = true;
                }
                continue;
            }

            if len != ENC_CIPHERTEXT_SIZE {
                if config.verbose {
                    eprintln!(
                        "  skipping Orchard action in tx {txid} #{idx}: unexpected ciphertext size {len}"
                    );
                }
                continue;
            }

            stats.orchard_actions_full += 1;
            match parse_full_orchard_action(action) {
                Ok(payload) => {
                    let domain = payload.domain();
                    if let Some(record) = recover_memo(&domain, ivk, &payload, network)? {
                        stats.memos_recovered += 1;
                        emit_memo_output(
                            config.json,
                            height,
                            &txid,
                            record,
                            &config.note_store,
                            &config.order_store,
                        )?;
                    }
                }
                Err(err) if config.verbose => {
                    eprintln!("  skipping full Orchard action in tx {txid} #{idx}: {err}");
                }
                Err(_) => {}
            }
        }
    }
    Ok(())
}

async fn fetch_full_transactions(
    client: &mut LightwalletdClient,
    ivk: &PreparedIncomingViewingKey,
    network: NetworkType,
    stats: &mut ScanStats,
    config: &ScanConfig,
) -> Result<()> {
    if stats.full_tx_candidates.is_empty() {
        return Ok(());
    }
    if config.verbose {
        eprintln!(
            "fetching {} full transaction(s) for Orchard memo recovery",
            stats.full_tx_candidates.len()
        );
    }
    let candidates = stats.full_tx_candidates.clone();
    for candidate in candidates {
        stats.full_tx_processed += 1;
        let txid_hex = format_txid(&candidate.txid_le);
        match fetch_full_transaction(client, &candidate.txid_le).await {
            Ok(raw) => {
                if let Err(err) = process_full_transaction(
                    raw, &candidate, &txid_hex, ivk, network, stats, config,
                ) {
                    stats.full_tx_parse_failures += 1;
                    if config.verbose {
                        eprintln!("  failed to process full tx {txid_hex}: {err}");
                    }
                }
            }
            Err(err) => {
                stats.full_tx_fetch_errors += 1;
                if config.verbose {
                    eprintln!("  failed to fetch full tx {txid_hex}: {err}");
                }
            }
        }
    }
    Ok(())
}

fn process_full_transaction(
    raw_tx: RawTransaction,
    candidate: &CandidateTx,
    txid_hex: &str,
    ivk: &PreparedIncomingViewingKey,
    network: NetworkType,
    stats: &mut ScanStats,
    config: &ScanConfig,
) -> Result<()> {
    if raw_tx.data.is_empty() {
        return Err(anyhow!("empty serialized bytes for tx {txid_hex}"));
    }
    let block_height =
        BlockHeight::try_from(candidate.height).unwrap_or_else(|_| BlockHeight::from(u32::MAX));
    let branch = match network {
        NetworkType::Test | NetworkType::Regtest => {
            BranchId::for_height(&TEST_NETWORK, block_height)
        }
        NetworkType::Main => BranchId::for_height(&MAIN_NETWORK, block_height),
    };
    let tx = Transaction::read(Cursor::new(&raw_tx.data), branch)
        .map_err(|e| anyhow!("failed to parse consensus tx {txid_hex}: {e}"))?;
    stats.full_tx_parsed += 1;

    if let Some(bundle) = tx.orchard_bundle() {
        for action in bundle.actions() {
            let domain = OrchardDomain::for_action(action);
            if let Some(record) = recover_memo(&domain, ivk, action, network)? {
                stats.memos_recovered += 1;
                stats.memos_recovered_full += 1;
                emit_memo_output(
                    config.json,
                    candidate.height,
                    txid_hex,
                    record,
                    &config.note_store,
                    &config.order_store,
                )?;
            }
        }
    }
    Ok(())
}

fn recover_memo<O: ShieldedOutput<OrchardDomain>>(
    domain: &OrchardDomain,
    ivk: &PreparedIncomingViewingKey,
    output: &O,
    network: NetworkType,
) -> Result<Option<RecoveredMemo>> {
    let Some((note, recipient, memo_bytes)) = try_note_decryption(domain, ivk, output) else {
        return Ok(None);
    };
    let value = i64::try_from(note.value().inner())
        .map_err(|_| anyhow!("note value does not fit in i64"))?;
    Ok(Some(RecoveredMemo {
        value,
        receiver: encode_receiver(recipient, network),
        memo_raw: format_memo(&memo_bytes),
    }))
}

pub struct OrchardActionPayload {
    pub nullifier: Nullifier,
    pub cmx: ExtractedNoteCommitment,
    pub ephemeral_key: EphemeralKeyBytes,
    pub enc_ciphertext: NoteBytesData<ENC_CIPHERTEXT_SIZE>,
}

impl OrchardActionPayload {
    pub fn domain(&self) -> OrchardDomain {
        let compact = OrchardCompactAction::from_parts(
            self.nullifier,
            self.cmx,
            self.ephemeral_key.clone(),
            self.compact_ciphertext(),
        );
        OrchardDomain::for_compact_action(&compact)
    }

    fn compact_ciphertext(&self) -> [u8; COMPACT_NOTE_SIZE] {
        self.enc_ciphertext.0[..COMPACT_NOTE_SIZE]
            .try_into()
            .expect("compact ciphertext slice has exact length")
    }
}

impl ShieldedOutput<OrchardDomain> for OrchardActionPayload {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        self.ephemeral_key.clone()
    }

    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }

    fn enc_ciphertext(&self) -> Option<&NoteBytesData<ENC_CIPHERTEXT_SIZE>> {
        Some(&self.enc_ciphertext)
    }

    fn enc_ciphertext_compact(&self) -> NoteBytesData<COMPACT_NOTE_SIZE> {
        NoteBytesData(self.compact_ciphertext())
    }
}

pub fn parse_compact_orchard_action(action: &CompactOrchardAction) -> Result<OrchardCompactAction> {
    let nullifier =
        Option::<Nullifier>::from(Nullifier::from_bytes(&to_fixed::<32>(&action.nullifier)?))
            .ok_or_else(|| anyhow!("invalid Orchard nullifier encoding"))?;
    let cmx =
        Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&to_fixed::<
            32,
        >(
            &action.cmx,
        )?))
        .ok_or_else(|| anyhow!("invalid Orchard cmx encoding"))?;
    let ephemeral_key = EphemeralKeyBytes(to_fixed::<32>(&action.ephemeral_key)?);
    let compact_ciphertext = to_fixed::<COMPACT_NOTE_SIZE>(&action.ciphertext)?;
    Ok(OrchardCompactAction::from_parts(
        nullifier,
        cmx,
        ephemeral_key,
        compact_ciphertext,
    ))
}

pub fn parse_full_orchard_action(action: &CompactOrchardAction) -> Result<OrchardActionPayload> {
    let nullifier =
        Option::<Nullifier>::from(Nullifier::from_bytes(&to_fixed::<32>(&action.nullifier)?))
            .ok_or_else(|| anyhow!("invalid Orchard nullifier encoding"))?;
    let cmx =
        Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&to_fixed::<
            32,
        >(
            &action.cmx,
        )?))
        .ok_or_else(|| anyhow!("invalid Orchard cmx encoding"))?;
    let ephemeral_key = EphemeralKeyBytes(to_fixed::<32>(&action.ephemeral_key)?);
    let enc_ciphertext_bytes = to_fixed::<ENC_CIPHERTEXT_SIZE>(&action.ciphertext)?;
    Ok(OrchardActionPayload {
        nullifier,
        cmx,
        ephemeral_key,
        enc_ciphertext: NoteBytesData(enc_ciphertext_bytes),
    })
}

fn to_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected {N} bytes, found {}", bytes.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{derive_wallet_from_seed, parse_orchard_key};
    use orchard::{
        keys::Scope,
        note::{NoteVersion, RandomSeed, Rho},
        note_encryption::OrchardNoteEncryption,
        value::NoteValue,
    };

    fn dummy_action_with_ciphertext(len: usize) -> CompactOrchardAction {
        CompactOrchardAction {
            nullifier: vec![0; 32],
            cmx: vec![0; 32],
            ephemeral_key: vec![0; 32],
            ciphertext: vec![0; len],
        }
    }

    #[test]
    fn parse_action_ciphertext_lengths() {
        let full = dummy_action_with_ciphertext(ENC_CIPHERTEXT_SIZE);
        let parsed = parse_full_orchard_action(&full).expect("full action parses");
        assert_eq!(parsed.enc_ciphertext.0.len(), ENC_CIPHERTEXT_SIZE);

        let compact = dummy_action_with_ciphertext(COMPACT_NOTE_SIZE);
        assert!(parse_compact_orchard_action(&compact).is_ok());
        assert!(parse_full_orchard_action(&compact).is_err());

        assert!(parse_full_orchard_action(&dummy_action_with_ciphertext(0)).is_err());
        assert!(
            parse_full_orchard_action(&dummy_action_with_ciphertext(COMPACT_NOTE_SIZE + 1))
                .is_err()
        );
    }

    use zcash_note_encryption::Domain;

    #[test]
    fn orchard_encrypt_compact_filter_and_full_memo_round_trip() {
        // Derive two distinct Orchard wallets: Alice (recipient) and Bob (unrelated viewer).
        let alice_wallet = derive_wallet_from_seed([0x11u8; 32]).expect("alice wallet");
        let bob_wallet = derive_wallet_from_seed([0x22u8; 32]).expect("bob wallet");
        let alice_key = parse_orchard_key(&alice_wallet.ufvk).expect("alice ufvk");
        let bob_key = parse_orchard_key(&bob_wallet.ufvk).expect("bob ufvk");

        let recipient = alice_key.fvk.address_at(0u32, Scope::External);
        let nf_bytes = [0x07u8; 32];
        let nullifier =
            Option::<Nullifier>::from(Nullifier::from_bytes(&nf_bytes)).expect("valid nullifier");
        let rho = Option::<Rho>::from(Rho::from_bytes(&nf_bytes)).expect("valid rho");
        let rseed = RandomSeed::from_bytes([0x99u8; 32], &rho).expect("valid rseed");
        let note = orchard::Note::from_parts(
            recipient,
            NoteValue::from_raw(42_000),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .expect("valid Orchard note");
        let cmx = ExtractedNoteCommitment::from(note.commitment());

        let mut memo = [0u8; 512];
        let msg = b"privacy is the precondition of freedom";
        memo[..msg.len()].copy_from_slice(msg);

        let encryptor = OrchardNoteEncryption::new(None, note, memo);
        let enc_ciphertext = encryptor.encrypt_note_plaintext();
        let ephemeral_key = <OrchardDomain as Domain>::epk_bytes(encryptor.epk());

        // 1. Compact trial decryption: Alice matches, Bob does not.
        let compact = OrchardCompactAction::from_parts(
            nullifier,
            cmx,
            ephemeral_key.clone(),
            enc_ciphertext.0[..COMPACT_NOTE_SIZE]
                .try_into()
                .expect("compact prefix"),
        );
        let compact_domain = OrchardDomain::for_compact_action(&compact);
        let (decrypted_compact, _) =
            try_compact_note_decryption(&compact_domain, &alice_key.prepared_ivk, &compact)
                .expect("Alice's IVK must match compact ciphertext");
        assert_eq!(decrypted_compact.value().inner(), 42_000);
        assert!(
            try_compact_note_decryption(&compact_domain, &bob_key.prepared_ivk, &compact).is_none(),
            "Bob's IVK must not decrypt Alice's note"
        );

        // 2. Full memo recovery: Alice recovers exact value, receiver UA, and memo text.
        let full_payload = OrchardActionPayload {
            nullifier,
            cmx,
            ephemeral_key,
            enc_ciphertext,
        };
        let full_domain = full_payload.domain();
        let recovered = recover_memo(
            &full_domain,
            &alice_key.prepared_ivk,
            &full_payload,
            NetworkType::Main,
        )
        .expect("decrypt succeeds")
        .expect("Alice recovers note");

        assert_eq!(recovered.value, 42_000);
        assert_eq!(recovered.receiver, alice_wallet.ua);
        assert_eq!(
            recovered.memo_raw.as_deref(),
            Some("privacy is the precondition of freedom")
        );
        assert!(recover_memo(
            &full_domain,
            &bob_key.prepared_ivk,
            &full_payload,
            NetworkType::Main,
        )
        .expect("no error")
        .is_none());
    }
}
