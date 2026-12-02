use std::collections::{HashSet, VecDeque};
use std::convert::{TryFrom, TryInto};
use std::env;
use std::fs;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axum::{extract::State, response::Html, routing::get, Json, Router};
use bech32::{self, FromBase32, Variant};
use clap::{Parser, Subcommand};
use hex::{self, encode as hex_encode};
use http::Uri;
use orchard::{
    keys::{
        FullViewingKey as OrchardFullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey,
    },
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{
        CompactAction as OrchardCompactAction, OrchardDomain, COMPACT_NOTE_SIZE,
        ENC_CIPHERTEXT_SIZE,
    },
    Action as OrchardAction, Address as OrchardAddress,
};
use rand::{rngs::OsRng, RngCore};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::Request;
use walletrpc::{
    compact_tx_streamer_client::CompactTxStreamerClient, BlockId, BlockRange, ChainSpec,
    CompactBlock, CompactOrchardAction, RawTransaction, TxFilter,
};
use zcash_address::unified::{self, Encoding, Fvk, Revision, Uitem};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_note_encryption::{
    note_bytes::NoteBytesData, try_note_decryption, EphemeralKeyBytes, ShieldedOutput,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, MAIN_NETWORK, TEST_NETWORK},
    constants::mainnet::COIN_TYPE as MAINNET_COIN_TYPE,
};
use zip32::AccountId;

#[derive(Parser, Debug)]
#[command(
    name = "zec-watch",
    about = "Print latest Zcash block height via lightwalletd"
)]
struct Cli {
    /// Lightwalletd URI (https://host:port)
    #[arg(
        long = "lwd",
        visible_alias = "lwd-uri",
        default_value = "https://zec.rocks:443"
    )]
    lwd: String,
    /// Verbose output
    #[arg(long, short = 'v')]
    verbose: bool,
    /// Emit memo events as JSON lines on stdout
    #[arg(long, global = true)]
    json: bool,
    /// Follow the chain and keep streaming memo events
    #[arg(long, global = true)]
    follow: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a height range for Orchard memos recoverable with the provided (U)FVK.
    Memos {
        /// Unified or Orchard full viewing key (UFVK / ZXVIEW... / hex)
        #[arg(long = "ufvk")]
        ufvk: String,
        /// Optional inclusive start height
        #[arg(long)]
        start: Option<u64>,
        /// Optional inclusive end height
        #[arg(long)]
        end: Option<u64>,
        /// Minimum confirmations to require when using the latest height
        #[arg(long = "min-confirms", default_value_t = 3)]
        min_confirms: u32,
    },
    /// Generate a fresh Orchard UA + UFVK for demo/testing.
    Keys,
    /// Run a public memo wall HTTP server backed by a shielded address
    Wall {
        /// Unified or Orchard full viewing key (UFVK / ZXVIEW... / hex)
        #[arg(long = "ufvk")]
        ufvk: String,
        /// Shielded unified address to display for incoming memos
        #[arg(long = "address")]
        address: Option<String>,
        /// Bind address/port for the HTTP service (host:port)
        #[arg(long = "bind", default_value = "0.0.0.0:8080")]
        bind: String,
        /// Minimum confirmations before displaying notes
        #[arg(long = "min-confirms", default_value_t = 0)]
        min_confirms: u32,
    },
}

mod walletrpc {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

const DEFAULT_SCAN_LENGTH: u64 = 500;
type ZcashNetwork = NetworkType;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Memos {
            ufvk,
            start,
            end,
            min_confirms,
        }) => {
            run_memo_reader(
                &cli.lwd,
                ufvk,
                start,
                end,
                min_confirms.into(),
                cli.verbose,
                cli.json,
                cli.follow,
            )
            .await?;
        }
        Some(Commands::Keys) => {
            run_keys()?;
        }
        Some(Commands::Wall {
            ufvk,
            address,
            bind,
            min_confirms,
        }) => {
            run_wall(
                &cli.lwd,
                ufvk,
                address,
                None,
                min_confirms.into(),
                &bind,
                cli.verbose,
            )
            .await?;
        }
        None => {
            if cli.verbose {
                eprintln!("connecting to {}", cli.lwd);
            }
            let h = latest_height(&cli.lwd).await?;
            println!("height={} uri={}", h, cli.lwd);
        }
    }
    Ok(())
}

async fn run_memo_reader(
    uri: &str,
    key_input: String,
    start: Option<u64>,
    end: Option<u64>,
    min_confirms: u64,
    verbose: bool,
    json: bool,
    follow: bool,
) -> Result<()> {
    let orchard_key = parse_orchard_key(&key_input)?;
    if verbose {
        eprintln!(
            "parsed UFVK: network={:?}, has_orchard=true, scope=external",
            orchard_key.network
        );
        eprintln!("connecting to {} for memo scan", uri);
    }
    let mut client = connect_lightwalletd(uri).await?;
    if follow {
        if end.is_some() {
            eprintln!("warning: --end is ignored when --follow is set; running in tailing mode.");
        }
        run_following_scan(
            &mut client,
            &orchard_key,
            start,
            min_confirms,
            verbose,
            json,
        )
        .await
    } else {
        run_single_scan(
            &mut client,
            &orchard_key,
            start,
            end,
            min_confirms,
            verbose,
            json,
        )
        .await
    }
}

async fn run_single_scan(
    client: &mut CompactTxStreamerClient<Channel>,
    orchard_key: &OrchardKeyMaterial,
    start: Option<u64>,
    end: Option<u64>,
    min_confirms: u64,
    verbose: bool,
    json: bool,
) -> Result<()> {
    let (start_height, end_height) = resolve_scan_range(client, start, end, min_confirms).await?;
    if verbose {
        eprintln!(
            "scanning Orchard memos in blocks {}..{} (min_confirms={})",
            start_height, end_height, min_confirms
        );
    }
    let mut stats = scan_compact_blocks(
        client,
        &orchard_key.prepared_ivk,
        orchard_key.network,
        start_height,
        end_height,
        verbose,
        json,
    )
    .await?;
    fetch_full_transactions(
        client,
        &orchard_key.prepared_ivk,
        orchard_key.network,
        &mut stats,
        verbose,
        json,
    )
    .await?;
    stats.print_summary();
    Ok(())
}

async fn run_following_scan(
    client: &mut CompactTxStreamerClient<Channel>,
    orchard_key: &OrchardKeyMaterial,
    start: Option<u64>,
    min_confirms: u64,
    verbose: bool,
    json: bool,
) -> Result<()> {
    let (start_height, end_height) = resolve_scan_range(client, start, None, min_confirms).await?;
    let mut cursor = start_height;

    if verbose {
        eprintln!(
            "initial follow scan: Orchard memos in blocks {}..{} (min_confirms={})",
            start_height, end_height, min_confirms
        );
    }

    let mut stats = scan_compact_blocks(
        client,
        &orchard_key.prepared_ivk,
        orchard_key.network,
        cursor,
        end_height,
        verbose,
        json,
    )
    .await?;
    fetch_full_transactions(
        client,
        &orchard_key.prepared_ivk,
        orchard_key.network,
        &mut stats,
        verbose,
        json,
    )
    .await?;
    print_follow_summary(&stats, verbose);
    cursor = end_height.saturating_add(1);

    loop {
        let latest = fetch_latest_height(client).await?;
        let safe_end = latest.checked_sub(min_confirms).unwrap_or(0);

        if safe_end < cursor {
            if verbose {
                eprintln!(
                    "no new confirmed blocks yet (cursor={}, latest={}, min_confirms={})",
                    cursor, latest, min_confirms
                );
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }

        if verbose {
            eprintln!(
                "follow scan: Orchard memos in blocks {}..{} (min_confirms={})",
                cursor, safe_end, min_confirms
            );
        }

        let mut stats = scan_compact_blocks(
            client,
            &orchard_key.prepared_ivk,
            orchard_key.network,
            cursor,
            safe_end,
            verbose,
            json,
        )
        .await?;
        fetch_full_transactions(
            client,
            &orchard_key.prepared_ivk,
            orchard_key.network,
            &mut stats,
            verbose,
            json,
        )
        .await?;
        print_follow_summary(&stats, verbose);

        cursor = safe_end.saturating_add(1);
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

struct OrchardKeyMaterial {
    prepared_ivk: PreparedIncomingViewingKey,
    network: ZcashNetwork,
}

fn parse_orchard_key(input: &str) -> Result<OrchardKeyMaterial> {
    if let Some((ufvk, network)) = try_decode_ufvk(input) {
        let orchard = ufvk
            .orchard()
            .ok_or_else(|| anyhow!("UFVK does not contain an Orchard component"))?;
        let ivk = orchard.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            network,
        });
    }

    if let Some((bytes, network)) = decode_orchard_fvk_from_bech32(input)? {
        let fvk = OrchardFullViewingKey::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("invalid Orchard full viewing key bytes"))?;
        let ivk = fvk.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            network,
        });
    }

    if let Some(bytes) = decode_orchard_fvk_from_hex(input)? {
        let fvk = OrchardFullViewingKey::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("invalid Orchard full viewing key hex"))?;
        let ivk = fvk.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            network: ZcashNetwork::Main,
        });
    }

    Err(anyhow!(
        "unable to parse UFVK or Orchard FVK from provided input"
    ))
}

fn try_decode_ufvk(input: &str) -> Option<(UnifiedFullViewingKey, ZcashNetwork)> {
    if let Ok(ufvk) = UnifiedFullViewingKey::decode(&MAIN_NETWORK, input) {
        return Some((ufvk, ZcashNetwork::Main));
    }
    if let Ok(ufvk) = UnifiedFullViewingKey::decode(&TEST_NETWORK, input) {
        return Some((ufvk, ZcashNetwork::Test));
    }
    None
}

fn decode_orchard_fvk_from_bech32(input: &str) -> Result<Option<([u8; 96], ZcashNetwork)>> {
    let (hrp, data, variant) = match bech32::decode(input) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if variant != Variant::Bech32m {
        return Ok(None);
    }
    let raw = Vec::<u8>::from_base32(&data).context("failed to decode bech32 data")?;
    if raw.len() != 96 {
        return Err(anyhow!(
            "unexpected Orchard FVK length {}, expected 96 bytes",
            raw.len()
        ));
    }
    let network = match hrp.as_str() {
        "zxviews" => ZcashNetwork::Main,
        "zxviewtestsapling" => ZcashNetwork::Test,
        "zxviewregtestsapling" => ZcashNetwork::Regtest,
        _ => {
            return Err(anyhow!(
                "unrecognized Orchard FVK HRP '{}': expected zxviews*",
                hrp
            ))
        }
    };
    Ok(Some((
        raw.try_into()
            .expect("length checked to be exactly 96 bytes"),
        network,
    )))
}

fn decode_orchard_fvk_from_hex(input: &str) -> Result<Option<[u8; 96]>> {
    let candidate = input.strip_prefix("0x").unwrap_or(input);
    if candidate.len() != 192 {
        return Ok(None);
    }
    let decoded = hex::decode(candidate).context("invalid hex encoding for Orchard FVK")?;
    Ok(Some(
        decoded
            .try_into()
            .map_err(|_| anyhow!("invalid Orchard FVK length"))?,
    ))
}

async fn resolve_scan_range(
    client: &mut CompactTxStreamerClient<Channel>,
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
    let mut start_height = start.unwrap_or_else(|| end_height.saturating_sub(DEFAULT_SCAN_LENGTH));
    if start_height == 0 {
        start_height = 1;
    }
    if start_height > end_height {
        return Err(anyhow!(
            "start height {} exceeds end height {}",
            start_height,
            end_height
        ));
    }
    Ok((start_height, end_height))
}

async fn scan_compact_blocks(
    client: &mut CompactTxStreamerClient<Channel>,
    ivk: &PreparedIncomingViewingKey,
    network: ZcashNetwork,
    start: u64,
    end: u64,
    verbose: bool,
    json: bool,
) -> Result<ScanStats> {
    let mut stats = ScanStats::default();
    if verbose {
        eprintln!(
            "requesting Orchard blocks {}..{} for network {:?}",
            start, end, network
        );
    }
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
    let response = client.get_block_range(Request::new(range)).await?;
    let mut stream = response.into_inner();
    while let Some(block) = stream.message().await? {
        stats.blocks_scanned += 1;
        process_block(&block, ivk, network, verbose, json, &mut stats)?;
    }
    Ok(stats)
}

fn process_block(
    block: &CompactBlock,
    ivk: &PreparedIncomingViewingKey,
    network: ZcashNetwork,
    verbose: bool,
    json: bool,
    stats: &mut ScanStats,
) -> Result<()> {
    let height = block.height;
    if verbose {
        eprintln!("processing block {} with {} txs", height, block.vtx.len());
    }
    for tx in &block.vtx {
        let txid = format_txid(&tx.hash);
        if verbose {
            eprintln!("  tx {}: {} Orchard actions", txid, tx.actions.len());
        }
        if !tx.actions.is_empty() {
            stats.txs_with_orchard += 1;
        }
        let mut queued_candidate = false;
        let mut logged_invalid = false;
        for (idx, action) in tx.actions.iter().enumerate() {
            if verbose {
                eprintln!(
                    "    action #{} ciphertext_len={}",
                    idx,
                    action.ciphertext.len()
                );
            }
            stats.orchard_actions_total += 1;
            let len = action.ciphertext.len();
            if len == 0 || len == COMPACT_NOTE_SIZE {
                stats.orchard_actions_compact_only += 1;
                if !queued_candidate {
                    stats.queue_full_tx(height, &tx.hash);
                    queued_candidate = true;
                }
                if verbose && !stats.compact_warning_emitted {
                    eprintln!("NOTE: Orchard actions appear to be compact-only (ciphertext_len={}): Orchard memos cannot be recovered from compact ciphertext.", len);
                    stats.compact_warning_emitted = true;
                }
                if verbose {
                    let reason = if len == 0 {
                        "empty ciphertext"
                    } else {
                        "compact ciphertext (insufficient data for memo)"
                    };
                    eprintln!("    action #{} skipped: {}", idx, reason);
                }
                continue;
            }
            if len != ENC_CIPHERTEXT_SIZE {
                if verbose && !logged_invalid {
                    eprintln!(
                        "skipping Orchard action(s) in tx {} at height {}: unexpected ciphertext size {}",
                        txid,
                        height,
                        len
                    );
                    logged_invalid = true;
                }
                continue;
            }
            stats.orchard_actions_full += 1;
            match parse_full_orchard_action(action) {
                Ok(payload) => {
                    if verbose {
                        eprintln!(
                            "    attempting Orchard memo decode: tx {} @ height {}, action #{}",
                            txid, height, idx
                        );
                    }
                    match recover_memo(&payload, ivk, network) {
                        Ok(Some(record)) => {
                            if verbose {
                                let memo_len =
                                    record.memo_raw.as_ref().map(|m| m.len()).unwrap_or(0);
                                eprintln!(
                        "    recovered memo: height={} txid={} valueZat={} receiver={} memo_len={}",
                        height,
                        txid,
                        record.value,
                        record.receiver,
                        memo_len
                    );
                            }
                            stats.memos_recovered += 1;
                            emit_memo_output(json, height, &txid, record)?;
                        }
                        Ok(None) => {}
                        Err(err) if verbose && !logged_invalid => {
                            eprintln!(
                                "skipping Orchard action(s) in tx {} at height {} during decrypt: {err} (action #{} ciphertext_len={})",
                                txid,
                                height,
                                idx,
                                action.ciphertext.len()
                            );
                            logged_invalid = true;
                        }
                        Err(_) => {}
                    }
                }
                Err(err) if verbose && !logged_invalid => {
                    eprintln!(
                        "skipping Orchard action(s) in tx {} at height {} during parse: {err} (action #{} ciphertext_len={})",
                        txid,
                        height,
                        idx,
                        action.ciphertext.len()
                    );
                    logged_invalid = true;
                }
                Err(_) => {}
            }
        }
    }
    Ok(())
}

async fn fetch_full_transactions(
    client: &mut CompactTxStreamerClient<Channel>,
    ivk: &PreparedIncomingViewingKey,
    network: ZcashNetwork,
    stats: &mut ScanStats,
    verbose: bool,
    json: bool,
) -> Result<()> {
    if stats.full_tx_candidates.is_empty() {
        return Ok(());
    }
    if verbose {
        eprintln!(
            "starting full-tx fetch for {} candidate Orchard transactions",
            stats.full_tx_candidates.len()
        );
    }
    let candidates = stats.full_tx_candidates.clone();
    for candidate in candidates {
        stats.full_tx_processed += 1;
        let txid_hex = format_txid(&candidate.txid);
        if verbose {
            eprintln!(
                "fetching full tx for txid={} (height={})",
                txid_hex, candidate.height
            );
        }
        match fetch_full_transaction(client, &candidate.txid).await {
            Ok(raw) => {
                if let Err(err) = process_full_transaction(
                    raw, &candidate, &txid_hex, ivk, network, stats, verbose, json,
                ) {
                    stats.full_tx_parse_failures += 1;
                    if verbose {
                        eprintln!("    failed to process full tx {}: {err}", txid_hex);
                    }
                }
            }
            Err(err) => {
                stats.full_tx_fetch_errors += 1;
                if verbose {
                    eprintln!("    failed to fetch full tx {}: {err}", txid_hex);
                }
            }
        }
    }
    Ok(())
}

async fn fetch_full_transaction(
    client: &mut CompactTxStreamerClient<Channel>,
    txid: &[u8],
) -> Result<RawTransaction> {
    let filter = TxFilter {
        block: None,
        index: 0,
        hash: txid.to_vec(),
    };
    let response = client
        .get_transaction(Request::new(filter))
        .await
        .context("failed to request full transaction")?;
    Ok(response.into_inner())
}

fn process_full_transaction(
    raw_tx: RawTransaction,
    candidate: &CandidateTx,
    txid_hex: &str,
    ivk: &PreparedIncomingViewingKey,
    network: ZcashNetwork,
    stats: &mut ScanStats,
    verbose: bool,
    json: bool,
) -> Result<()> {
    let tx_bytes = raw_tx.data;
    if tx_bytes.is_empty() {
        return Err(anyhow!(
            "full transaction {} did not contain any serialized bytes",
            txid_hex
        ));
    }
    if verbose {
        let preview_len = tx_bytes.len().min(32);
        eprintln!(
            "    parsing full tx bytes: len={} preview={}",
            tx_bytes.len(),
            hex::encode(&tx_bytes[..preview_len])
        );
    }
    let block_height =
        BlockHeight::try_from(candidate.height).unwrap_or_else(|_| BlockHeight::from(u32::MAX));
    let branch = match network {
        ZcashNetwork::Test => BranchId::for_height(&TEST_NETWORK, block_height),
        ZcashNetwork::Regtest => BranchId::for_height(&TEST_NETWORK, block_height),
        _ => BranchId::for_height(&MAIN_NETWORK, block_height),
    };
    let tx = Transaction::read(Cursor::new(&tx_bytes), branch).map_err(|e| {
        let preview_len = tx_bytes.len().min(32);
        anyhow!(
            "failed to parse full transaction bytes (len={}, preview={}): {e}",
            tx_bytes.len(),
            hex::encode(&tx_bytes[..preview_len])
        )
    })?;
    stats.full_tx_parsed += 1;

    if let Some(bundle) = tx.orchard_bundle() {
        for (action_idx, action) in bundle.actions().iter().enumerate() {
            let payload = orchard_payload_from_action(action);
            match recover_memo(&payload, ivk, network) {
                Ok(Some(record)) => {
                    stats.memos_recovered += 1;
                    stats.memos_recovered_full += 1;
                    if verbose {
                        let memo_len = record.memo_raw.as_ref().map(|m| m.len()).unwrap_or(0);
                        eprintln!(
                            "    recovered memo via full-tx: tx {} action #{} valueZat={} receiver={} memo_len={}",
                            txid_hex,
                            action_idx,
                            record.value,
                            record.receiver,
                            memo_len
                        );
                    }
                    emit_memo_output(json, candidate.height, txid_hex, record)?;
                }
                Ok(None) => {}
                Err(err) => {
                    if verbose {
                        eprintln!(
                            "    failed to decrypt Orchard action from full tx {} action #{}: {err}",
                            txid_hex, action_idx
                        );
                    }
                }
            }
        }
    } else if verbose {
        eprintln!(
            "    full transaction {} had no Orchard bundle to inspect",
            txid_hex
        );
    }
    Ok(())
}

fn orchard_payload_from_action<A>(action: &OrchardAction<A>) -> OrchardActionPayload {
    let encrypted = action.encrypted_note();
    OrchardActionPayload {
        nullifier: *action.nullifier(),
        cmx: *action.cmx(),
        ephemeral_key: EphemeralKeyBytes(encrypted.epk_bytes),
        enc_ciphertext: encrypted.enc_ciphertext,
    }
}

struct RecoveredMemo {
    value: i64,
    receiver: String,
    memo_raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct OrderFields {
    sku: String,
    email: String,
    qty: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct OrderEvent {
    height: u64,
    txid: String,
    value_zat: i64,
    receiver: String,
    fields: OrderFields,
}

// NoteEvent already exposes height/tx/value/memo/receiver for the frontend views.
#[derive(Clone, Debug, serde::Serialize)]
struct NoteEvent {
    height: u64,
    txid: String,
    value_zat: i64,
    memo: Option<String>,
    receiver: String,
}

const ORDER_STORE_CAPACITY: usize = 1000;
static ORDER_STORE: OnceLock<Arc<OrderStore>> = OnceLock::new();
const NOTE_STORE_CAPACITY: usize = 1000;
static NOTE_STORE: OnceLock<Arc<NoteStore>> = OnceLock::new();

// TODO: Feed OrderEvent instances into an HTTP service (axum/warp) to power the zBay API.
fn order_store() -> Arc<OrderStore> {
    ORDER_STORE
        .get_or_init(|| Arc::new(OrderStore::new()))
        .clone()
}

fn note_store() -> Arc<NoteStore> {
    NOTE_STORE
        .get_or_init(|| Arc::new(NoteStore::new()))
        .clone()
}

/// In-memory buffer that keeps recent orders for upcoming HTTP handlers.
struct OrderStore {
    buffer: Mutex<VecDeque<OrderEvent>>,
}

#[allow(dead_code)] // Future HTTP endpoints will expose buffered orders.
impl OrderStore {
    fn new() -> Self {
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(ORDER_STORE_CAPACITY)),
        }
    }

    /// Store a freshly parsed order; drops the oldest entry when exceeding capacity.
    fn push(&self, event: OrderEvent) {
        let mut guard = self.buffer.lock().expect("order store mutex poisoned");
        guard.push_back(event);
        if guard.len() > ORDER_STORE_CAPACITY {
            guard.pop_front();
        }
    }

    /// Snapshot buffered orders for future HTTP handlers without blocking the scanner.
    fn snapshot(&self) -> Vec<OrderEvent> {
        let guard = self.buffer.lock().expect("order store mutex poisoned");
        guard.iter().cloned().collect()
    }

    #[cfg(test)]
    fn clear(&self) {
        let mut guard = self.buffer.lock().expect("order store mutex poisoned");
        guard.clear();
    }
}

struct NoteStore {
    buffer: Mutex<VecDeque<NoteEvent>>,
}

impl NoteStore {
    fn new() -> Self {
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(NOTE_STORE_CAPACITY)),
        }
    }

    fn push(&self, event: NoteEvent) {
        let mut guard = self.buffer.lock().expect("note store mutex poisoned");
        guard.push_back(event);
        if guard.len() > NOTE_STORE_CAPACITY {
            guard.pop_front();
        }
    }

    fn snapshot(&self) -> Vec<NoteEvent> {
        let guard = self.buffer.lock().expect("note store mutex poisoned");
        guard.iter().cloned().collect()
    }
}

#[derive(serde::Serialize)]
struct MemoEvent {
    height: u64,
    txid: String,
    value_zat: i64,
    receiver: String,
    memo_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sku: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qty: Option<u64>,
}

fn parse_order_memo(memo: &str) -> Option<OrderFields> {
    let mut sku = None;
    let mut email = None;
    let mut qty = None;

    for segment in memo.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = match segment.split_once('=') {
            Some(parts) => parts,
            None => continue,
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "sku" => sku = Some(value.to_string()),
            "email" => email = Some(value.to_string()),
            "qty" => match value.parse::<u64>() {
                Ok(parsed) => qty = Some(parsed),
                Err(_) => return None,
            },
            _ => {}
        }
    }

    let sku = sku?;
    let qty = qty?;
    let email = email.unwrap_or_default(); // Accept orders without email but record as an empty string.

    Some(OrderFields { sku, email, qty })
}

fn emit_memo_output(json: bool, height: u64, txid: &str, record: RecoveredMemo) -> Result<()> {
    let (event, order_fields) = build_memo_event(height, txid, &record);
    let RecoveredMemo {
        value,
        receiver,
        memo_raw,
    } = record;

    if let Some(fields) = order_fields {
        let order_event = OrderEvent {
            height,
            txid: txid.to_owned(),
            value_zat: value,
            receiver: receiver.clone(),
            fields,
        };
        let serialized = serde_json::to_string(&order_event)?;
        order_store().push(order_event);
        eprintln!("ORDER_EVENT: {serialized}");
    }
    let note_event = NoteEvent {
        height,
        txid: txid.to_owned(),
        value_zat: value,
        memo: memo_raw.clone(),
        receiver: receiver.clone(),
    };
    note_store().push(note_event);
    if json {
        println!("{}", serde_json::to_string(&event)?);
    } else {
        let memo_display = memo_raw.clone().unwrap_or_default();
        println!(
            "height={} txid={} valueZat={} memo={} receiver={}",
            height, txid, value, memo_display, receiver
        );
    }
    Ok(())
}

fn build_memo_event(
    height: u64,
    txid: &str,
    record: &RecoveredMemo,
) -> (MemoEvent, Option<OrderFields>) {
    let order_fields = record
        .memo_raw
        .as_ref()
        .and_then(|memo| parse_order_memo(memo));
    let event = MemoEvent {
        height,
        txid: txid.to_owned(),
        value_zat: record.value,
        receiver: record.receiver.clone(),
        memo_raw: record.memo_raw.clone(),
        sku: order_fields.as_ref().map(|fields| fields.sku.clone()),
        email: order_fields.as_ref().map(|fields| fields.email.clone()),
        qty: order_fields.as_ref().map(|fields| fields.qty),
    };
    (event, order_fields)
}

fn recover_memo(
    payload: &OrchardActionPayload,
    ivk: &PreparedIncomingViewingKey,
    network: ZcashNetwork,
) -> Result<Option<RecoveredMemo>> {
    let domain = payload.domain();
    let result = try_note_decryption(&domain, ivk, payload);
    let (note, recipient, memo_bytes) = match result {
        Some(tuple) => tuple,
        None => return Ok(None),
    };
    let value = i64::try_from(note.value().inner()).context("note value does not fit in i64")?;
    let receiver = encode_receiver(recipient, network);
    Ok(Some(RecoveredMemo {
        value,
        receiver,
        memo_raw: format_memo(&memo_bytes),
    }))
}

struct OrchardActionPayload {
    nullifier: Nullifier,
    cmx: ExtractedNoteCommitment,
    ephemeral_key: EphemeralKeyBytes,
    enc_ciphertext: NoteBytesData<ENC_CIPHERTEXT_SIZE>,
}

impl OrchardActionPayload {
    fn domain(&self) -> OrchardDomain {
        let compact_bytes: [u8; COMPACT_NOTE_SIZE] = self.compact_ciphertext();
        let compact = OrchardCompactAction::from_parts(
            self.nullifier,
            self.cmx,
            self.ephemeral_key.clone(),
            compact_bytes,
        );
        OrchardDomain::for_compact_action(&compact)
    }

    fn compact_ciphertext(&self) -> [u8; COMPACT_NOTE_SIZE] {
        self.enc_ciphertext.0[..COMPACT_NOTE_SIZE]
            .try_into()
            .expect("slice length matches COMPACT_NOTE_SIZE")
    }
}

fn parse_full_orchard_action(action: &CompactOrchardAction) -> Result<OrchardActionPayload> {
    let nullifier =
        Option::<Nullifier>::from(Nullifier::from_bytes(&to_fixed::<32>(&action.nullifier)?))
            .ok_or_else(|| anyhow!("invalid Orchard nullifier encoding in compact action"))?;
    let cmx =
        Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&to_fixed::<
            32,
        >(
            &action.cmx,
        )?))
        .ok_or_else(|| anyhow!("invalid cmx encoding in compact action"))?;
    let ephemeral_key = EphemeralKeyBytes(to_fixed::<32>(&action.ephemeral_key)?);
    let enc_ciphertext_bytes: [u8; ENC_CIPHERTEXT_SIZE] = action
        .ciphertext
        .clone()
        .try_into()
        .map_err(|_| anyhow!("unable to copy Orchard ciphertext bytes from compact action"))?;
    Ok(OrchardActionPayload {
        nullifier,
        cmx,
        ephemeral_key,
        enc_ciphertext: NoteBytesData(enc_ciphertext_bytes),
    })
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

fn to_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected {} bytes, found {}", N, bytes.len()))
}

fn encode_receiver(addr: OrchardAddress, network: ZcashNetwork) -> String {
    let raw = addr.to_raw_address_bytes();
    let receiver = unified::Receiver::Orchard(raw);
    match unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)]) {
        Ok(ua) => ua.encode(&network),
        Err(_) => format!("orchard:0x{}", hex_encode(raw)),
    }
}

fn format_memo(memo: &[u8]) -> Option<String> {
    if memo.iter().all(|&b| b == 0) {
        return None;
    }
    let last_nonzero = memo.iter().rposition(|&b| b != 0).map(|idx| idx + 1);
    let end = match last_nonzero {
        Some(pos) => pos,
        None => return None,
    };
    let trimmed = &memo[..end];
    match std::str::from_utf8(trimmed) {
        Ok(text) if text.chars().all(is_printable_char) => Some(text.to_string()),
        Ok(_) => Some(format!("0x{}", hex_encode(trimmed))),
        Err(_) => Some(format!("0x{}", hex_encode(trimmed))),
    }
}

fn is_printable_char(ch: char) -> bool {
    !ch.is_control() || matches!(ch, '\r' | '\n' | '\t')
}

fn format_txid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "unknown".to_string()
    } else {
        hex_encode(bytes)
    }
}

async fn latest_height(uri: &str) -> Result<u64> {
    let mut client = connect_lightwalletd(uri).await?;
    fetch_latest_height(&mut client).await
}

async fn fetch_latest_height(client: &mut CompactTxStreamerClient<Channel>) -> Result<u64> {
    let resp = client
        .get_latest_block(Request::new(ChainSpec::default()))
        .await?;
    Ok(resp.into_inner().height)
}

async fn connect_lightwalletd(uri: &str) -> Result<CompactTxStreamerClient<Channel>> {
    let endpoint = build_endpoint(uri)?;
    let channel = endpoint.connect().await?;
    Ok(CompactTxStreamerClient::new(channel))
}

fn build_endpoint(uri: &str) -> Result<Endpoint> {
    let parsed: Uri = uri
        .parse()
        .map_err(|e| anyhow!("failed to parse URI '{}': {e}", uri))?;
    let host = parsed
        .host()
        .ok_or_else(|| anyhow!("no host component in URI '{}'", uri))?;
    let tls = ClientTlsConfig::new().domain_name(host);
    let endpoint = Endpoint::from_shared(uri.to_string())?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .tcp_nodelay(true);
    Ok(endpoint)
}

fn run_keys() -> Result<()> {
    let wallet = load_or_create_mainnet_wallet()?;
    println!("network=main");
    println!("orchard_ua={}", wallet.ua);
    println!("ufvk={}", wallet.ufvk);
    println!("orchard_fvk_hex={}", wallet.fvk_hex);
    // WARNING: the seed is stored unencrypted and printed here so you can back it up.
    println!("secret_seed_hex={}", hex_encode(wallet.seed));
    Ok(())
}

async fn run_wall(
    uri: &str,
    key_input: String,
    address: Option<String>,
    start: Option<u64>,
    min_confirms: u64,
    bind: &str,
    verbose: bool,
) -> Result<()> {
    let orchard_key = parse_orchard_key(&key_input)?;
    if verbose {
        eprintln!(
            "parsed UFVK: network={:?}, has_orchard=true, scope=external",
            orchard_key.network
        );
    }
    let mut client = connect_lightwalletd(uri).await?;
    eprintln!(
        "Starting ZecWall: scanning with UFVK, serving HTTP on {}",
        bind
    );
    let bind_clone = bind.to_string();
    let display_addr = address.unwrap_or_else(|| "Set --address <unified-address>".to_string());
    let server_handle =
        tokio::spawn(async move { start_wall_http_server(bind_clone, display_addr).await });
    let scan_result = run_following_scan(
        &mut client,
        &orchard_key,
        start,
        min_confirms,
        verbose,
        false,
    )
    .await;
    match scan_result {
        Ok(_) => {
            eprintln!("ZecWall scanner exited cleanly; shutting down HTTP server");
            server_handle.abort();
            let _ = server_handle.await;
            Ok(())
        }
        Err(err) => {
            eprintln!("ZecWall scanner exited with error: {err:?}");
            server_handle.abort();
            let _ = server_handle.await;
            Err(err)
        }
    }
}

async fn start_wall_http_server(bind: String, wall_addr: String) -> Result<()> {
    let addr: SocketAddr = bind.parse().context("invalid bind address")?;
    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/events", get(get_events))
        .with_state(Arc::new(wall_addr));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("ZecWall HTTP server listening on http://{}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}

const HTML_TEMPLATE: &str = r#"<!DOCTYPE html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>ZecWall - Zcash Shielded Memo Wall</title>
    <style>
      body {
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        max-width: 800px;
        margin: 2rem auto;
        padding: 0 1rem;
        background: #f5f5f5;
      }
      h1 {
        color: #333;
      }
      .address-box {
        background: #fff;
        border: 2px solid #ddd;
        border-radius: 8px;
        padding: 1rem;
        margin: 1rem 0;
        word-break: break-all;
      }
      .note {
        background: #fff;
        border-left: 4px solid #f4b728;
        padding: 1rem;
        margin: 0.75rem 0;
        border-radius: 4px;
      }
      .meta {
        font-size: 0.85rem;
        color: #666;
        margin-bottom: 0.5rem;
      }
      .memo {
        margin-top: 0.5rem;
        white-space: pre-wrap;
        font-family: ui-monospace, monospace;
      }
      .no-memo {
        font-style: italic;
        color: #999;
      }
    </style>
  </head>
  <body>
    <h1>ZecWall</h1>
    <p>
      Send ZEC (&ge;0.0001) with a memo to appear on this public wall. Your
      message will be visible to everyone!
    </p>

    <div class="address-box">
      <strong>Send to:</strong><br />
      <code id="addr"></code>
    </div>

    <h2>Top Donations</h2>
    <div id="top-donations">
      <p style="color: #999;">Loading...</p>
    </div>

    <h2>Recent Messages</h2>
    <div id="recent-messages">Loading...</div>

    <script>
      const WALL_ADDR = __WALL_ADDR_JSON__;
      document.getElementById('addr').textContent = WALL_ADDR;

      async function loadNotes() {
        try {
          const res = await fetch('/api/events');
          const notes = await res.json();
          renderTopDonations(notes);
          renderRecentMessages(notes);
        } catch (e) {
          console.error('Failed to load notes:', e);
        }
      }

      function renderRecentMessages(events) {
        const container = document.getElementById('recent-messages');
        if (events.length === 0) {
          container.innerHTML =
            '<p style="color: #999;">No messages yet. Be the first!</p>';
          return;
        }

        container.innerHTML = '';
        events
          .slice()
          .reverse()
          .forEach((ev) => {
            container.appendChild(createNoteCard(ev));
          });
      }

      function renderTopDonations(events) {
        const container = document.getElementById('top-donations');
        const donations = events
          .filter((ev) => (ev.value_zat || 0) > 0)
          .sort((a, b) => {
            if (b.value_zat !== a.value_zat) {
              return b.value_zat - a.value_zat;
            }
            return b.height - a.height;
          })
          .slice(0, 3);

        if (donations.length === 0) {
          container.innerHTML =
            '<p style="color: #999;">No paid donations yet - be the first!</p>';
          return;
        }

        container.innerHTML = '';
        donations.forEach((ev) => {
          container.appendChild(createNoteCard(ev));
        });
      }

      function createNoteCard(ev) {
        const div = document.createElement('div');
        div.className = 'note';
        const memoHtml = ev.memo
          ? `<div class="memo">${escapeHtml(ev.memo)}</div>`
          : `<div class="memo no-memo">No memo</div>`;
        const txLink = `<a href="${txUrl(ev.txid)}" target="_blank" rel="noopener noreferrer">tx ${shortTxid(ev.txid)}</a>`;
        div.innerHTML = `
        <div class="meta">
          Block ${ev.height} &middot; ${formatZec(ev.value_zat)} ZEC &middot; ${txLink}
        </div>
        ${memoHtml}
      `;
        return div;
      }

      function formatZec(value_zat) {
        return (value_zat / 100000000).toFixed(8);
      }

      function shortTxid(txid) {
        if (!txid) return '';
        return txid.slice(0, 8) + '\u2026';
      }

      function txUrl(txid) {
        return `https://mainnet.zcashexplorer.app/transactions/${txid}`;
      }

      function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
      }

      loadNotes();
      setInterval(loadNotes, 5000);
    </script>
  </body>
</html>
"#;

async fn serve_index(State(wall_addr): State<Arc<String>>) -> Html<String> {
    let addr_json = serde_json::to_string(wall_addr.as_str()).unwrap_or_else(|_| "\"\"".to_string());
    Html(HTML_TEMPLATE.replace("__WALL_ADDR_JSON__", &addr_json))
}

// Events are returned in insertion order; the frontend handles reversing/sorting as needed.
async fn get_events() -> Json<Vec<NoteEvent>> {
    Json(note_store().snapshot())
}

fn load_or_create_mainnet_wallet() -> Result<Wallet> {
    let path = wallet_file_path()?;
    if path.exists() {
        let wallet = load_wallet_from_disk(&path)?;
        eprintln!("loaded existing wallet from {}", path.display());
        Ok(wallet)
    } else {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create wallet directory {}", dir.display()))?;
        }
        let wallet = create_new_wallet()?;
        write_wallet_file(&path, &wallet)?;
        eprintln!(
            "created new mainnet test wallet at {} (seed stored unencrypted)",
            path.display()
        );
        Ok(wallet)
    }
}

fn create_new_wallet() -> Result<Wallet> {
    let mut rng = OsRng;
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    derive_wallet_from_seed(seed)
}

fn load_wallet_from_disk(path: &Path) -> Result<Wallet> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("failed to read wallet file {}", path.display()))?;
    let seed = parse_wallet_file(&contents)?;
    derive_wallet_from_seed(seed)
}

fn write_wallet_file(path: &Path, wallet: &Wallet) -> Result<()> {
    let mut data = String::new();
    data.push_str("network=main\n");
    data.push_str(&format!("seed_hex={}\n", hex_encode(wallet.seed)));
    data.push_str(&format!("orchard_ua={}\n", wallet.ua));
    data.push_str(&format!("ufvk={}\n", wallet.ufvk));
    data.push_str(&format!("orchard_fvk_hex={}\n", wallet.fvk_hex));
    // The wallet file stores the seed in plaintext; only use this for small test funds.
    fs::write(path, data).with_context(|| format!("failed to write wallet file {}", path.display()))
}

fn parse_wallet_file(contents: &str) -> Result<[u8; 32]> {
    let mut seed_hex: Option<&str> = None;
    let mut network: Option<&str> = None;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("malformed wallet line: '{line}'"))?;
        match key {
            "seed_hex" => seed_hex = Some(value),
            "network" => network = Some(value),
            _ => {}
        }
    }
    if network != Some("main") {
        return Err(anyhow!(
            "wallet file is for an unsupported network; back it up and remove it to regenerate"
        ));
    }
    let seed_hex = seed_hex.ok_or_else(|| anyhow!("wallet file missing seed_hex entry"))?;
    let bytes =
        hex::decode(seed_hex).map_err(|e| anyhow!("invalid seed_hex in wallet file: {e}"))?;
    if bytes.len() != 32 {
        return Err(anyhow!(
            "wallet seed_hex must be 32 bytes, found {} bytes",
            bytes.len()
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn derive_wallet_from_seed(seed: [u8; 32]) -> Result<Wallet> {
    let account =
        AccountId::try_from(0u32).map_err(|_| anyhow!("account 0 is not a valid account id"))?;
    let spending_key = SpendingKey::from_zip32_seed(&seed, MAINNET_COIN_TYPE, account)
        .map_err(|e| anyhow!("failed to derive Orchard spending key from seed: {e:?}"))?;
    let fvk = OrchardFullViewingKey::from(&spending_key);

    let unified_address = build_unified_address(&fvk)?;
    let orchard_fvk_bytes = fvk.to_bytes();
    let ufvk_container = unified::Ufvk::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Fvk::Orchard(orchard_fvk_bytes))],
    )
        .context("failed to construct unified viewing key container")?;
    let ufvk_encoded = ufvk_container.encode(&ZcashNetwork::Main);
    UnifiedFullViewingKey::decode(&MAIN_NETWORK, &ufvk_encoded)
        .map_err(|e| anyhow!("generated UFVK failed to round-trip via decode: {e}"))?;

    Ok(Wallet {
        seed,
        ua: unified_address,
        ufvk: ufvk_encoded,
        fvk_hex: hex_encode(orchard_fvk_bytes),
    })
}

fn build_unified_address(fvk: &OrchardFullViewingKey) -> Result<String> {
    let orchard_address = fvk.address_at(0u32, Scope::External);
    let receiver = unified::Receiver::Orchard(orchard_address.to_raw_address_bytes());
    let ua = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
        .context("failed to construct unified address from Orchard receiver")?;
    Ok(ua.encode(&ZcashNetwork::Main))
}

fn wallet_file_path() -> Result<PathBuf> {
    let home =
        env::var("HOME").context("HOME environment variable is not set; cannot locate wallet")?;
    Ok(PathBuf::from(home).join(".zec-watch/wallet-mainnet.txt"))
}

struct Wallet {
    seed: [u8; 32],
    ua: String,
    ufvk: String,
    fvk_hex: String,
}

#[derive(Default)]
struct ScanStats {
    blocks_scanned: u64,
    txs_with_orchard: u64,
    orchard_actions_total: u64,
    orchard_actions_compact_only: u64,
    orchard_actions_full: u64,
    memos_recovered: u64,
    compact_warning_emitted: bool,
    full_tx_candidates: Vec<CandidateTx>,
    full_tx_seen: HashSet<Vec<u8>>,
    full_tx_processed: u64,
    full_tx_parsed: u64,
    full_tx_parse_failures: u64,
    full_tx_fetch_errors: u64,
    memos_recovered_full: u64,
}

fn print_follow_summary(stats: &ScanStats, verbose: bool) {
    if verbose || stats.memos_recovered > 0 {
        stats.print_summary();
    }
}

impl ScanStats {
    fn queue_full_tx(&mut self, height: u64, txid: &[u8]) {
        if self.full_tx_seen.insert(txid.to_vec()) {
            self.full_tx_candidates.push(CandidateTx {
                height,
                txid: txid.to_vec(),
            });
        }
    }

    fn print_summary(&self) {
        eprintln!("scan summary:");
        eprintln!("  blocks_scanned = {}", self.blocks_scanned);
        eprintln!("  txs_with_orchard_actions = {}", self.txs_with_orchard);
        eprintln!("  orchard_actions_total = {}", self.orchard_actions_total);
        eprintln!(
            "  orchard_actions_compact_only = {}",
            self.orchard_actions_compact_only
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
        if self.full_tx_candidates.is_empty() {
            if self.orchard_actions_full == 0 && self.orchard_actions_compact_only > 0 {
                eprintln!(
                    "  note: Orchard memos were not recovered because this lightwalletd endpoint only returned compact Orchard ciphertext via get_block_range. Compact Orchard data lacks memo bytes; use a service or RPC that provides full Orchard ciphertext to recover memos."
                );
            }
        } else if self.full_tx_parsed == 0 {
            eprintln!(
                "  note: attempted full-tx memo recovery but no transaction bytes from GetTransaction could be parsed; ensure the backend returns raw consensus transactions."
            );
        } else if self.memos_recovered_full == 0 {
            eprintln!(
                "  note: parsed full transactions but found no decryptable Orchard memos for this UFVK in the scanned range."
            );
        }
    }
}

#[derive(Clone)]
struct CandidateTx {
    height: u64,
    txid: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn dummy_action_with_ciphertext(len: usize) -> CompactOrchardAction {
        let mut action = CompactOrchardAction::default();
        action.nullifier = vec![0; 32];
        action.cmx = vec![0; 32];
        action.ephemeral_key = vec![0; 32];
        action.ciphertext = vec![0; len];
        action
    }

    fn recovered_memo_with_bytes(bytes: &[u8]) -> RecoveredMemo {
        RecoveredMemo {
            value: 123,
            receiver: "u1dummy".to_string(),
            memo_raw: format_memo(bytes),
        }
    }

    #[test]
    fn parse_full_ciphertext_action() {
        let action = dummy_action_with_ciphertext(ENC_CIPHERTEXT_SIZE);
        let parsed = parse_full_orchard_action(&action).expect("parsing should succeed");
        assert_eq!(parsed.enc_ciphertext.0.len(), ENC_CIPHERTEXT_SIZE);
    }

    #[test]
    fn parse_compact_ciphertext_action_is_skipped() {
        let action = dummy_action_with_ciphertext(COMPACT_NOTE_SIZE);
        assert!(parse_full_orchard_action(&action).is_err());
    }

    #[test]
    fn parse_empty_ciphertext_action_is_none() {
        let action = dummy_action_with_ciphertext(0);
        assert!(parse_full_orchard_action(&action).is_err());
    }

    #[test]
    fn parse_invalid_ciphertext_action_fails() {
        let action = dummy_action_with_ciphertext(COMPACT_NOTE_SIZE + 1);
        assert!(parse_full_orchard_action(&action).is_err());
    }

    static GLOBAL_STORE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn memoless_notes_emit_events() {
        let _guard = GLOBAL_STORE_TEST_LOCK.lock().unwrap();
        let memo_bytes = vec![0u8; 512];
        let record = recovered_memo_with_bytes(&memo_bytes);
        assert!(record.memo_raw.is_none());
        let (event, order_fields) = build_memo_event(1, "tx-zero", &record);
        assert!(order_fields.is_none());
        let json = serde_json::to_string(&event).expect("serialize");
        assert!(json.contains("\"memo_raw\":null"));
        let store = order_store();
        store.clear();
        emit_memo_output(true, 1, "tx-zero", record).expect("emit should succeed");
        assert!(store.snapshot().is_empty());
    }

    #[test]
    fn short_binary_memo_emits_hex_and_no_order() {
        let _guard = GLOBAL_STORE_TEST_LOCK.lock().unwrap();
        let memo_bytes = vec![0xf6u8];
        let record = recovered_memo_with_bytes(&memo_bytes);
        assert_eq!(record.memo_raw.as_deref(), Some("0xf6"));
        let (event, order_fields) = build_memo_event(2, "tx-short", &record);
        assert_eq!(event.memo_raw.as_deref(), Some("0xf6"));
        assert!(order_fields.is_none());
        let store = order_store();
        store.clear();
        emit_memo_output(true, 2, "tx-short", record).expect("emit should succeed");
        assert!(store.snapshot().is_empty());
    }

    #[test]
    fn parse_order_memo_valid_full() {
        let memo = "sku=ZEC-HOODIE-BLK-M;email=buyer@example.com;qty=2";
        let fields = parse_order_memo(memo).expect("expected order");
        assert_eq!(fields.sku, "ZEC-HOODIE-BLK-M");
        assert_eq!(fields.email, "buyer@example.com");
        assert_eq!(fields.qty, 2);
    }

    #[test]
    fn parse_order_memo_mixed_order() {
        let memo = "qty=5;SKU=TEST123;email=buyer@example.com";
        let fields = parse_order_memo(memo).expect("expected order");
        assert_eq!(fields.sku, "TEST123");
        assert_eq!(fields.email, "buyer@example.com");
        assert_eq!(fields.qty, 5);
    }

    #[test]
    fn parse_order_memo_missing_email() {
        let memo = "SKU=NOEMAIL;qty=1";
        let fields = parse_order_memo(memo).expect("expected order without email");
        assert_eq!(fields.sku, "NOEMAIL");
        assert_eq!(fields.email, "");
        assert_eq!(fields.qty, 1);
    }

    #[test]
    fn parse_order_memo_invalid_qty() {
        assert!(parse_order_memo("sku=foo;qty=bar").is_none());
    }

    #[test]
    fn parse_order_memo_not_an_order() {
        assert!(parse_order_memo("hello world").is_none());
    }

    fn dummy_order_event(height: u64, txid: &str) -> OrderEvent {
        OrderEvent {
            height,
            txid: txid.to_string(),
            value_zat: height as i64,
            receiver: "u1dummy".to_string(),
            fields: OrderFields {
                sku: format!("SKU{height}"),
                email: format!("buyer{height}@example.com"),
                qty: height,
            },
        }
    }

    #[test]
    fn order_store_push_and_snapshot_in_order() {
        let store = OrderStore::new();
        store.push(dummy_order_event(1, "tx1"));
        store.push(dummy_order_event(2, "tx2"));
        store.push(dummy_order_event(3, "tx3"));

        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 3);
        assert_eq!(snapshot[0].txid, "tx1");
        assert_eq!(snapshot[2].txid, "tx3");
    }

    #[test]
    fn order_store_is_thread_safe() {
        let store = Arc::new(OrderStore::new());
        let mut handles = Vec::new();
        for idx in 0..10u64 {
            let store_clone = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                store_clone.push(dummy_order_event(idx, &format!("tx{idx}")));
            }));
        }
        for handle in handles {
            handle.join().expect("thread panicked");
        }
        let mut snapshot = store.snapshot();
        snapshot.sort_by_key(|evt| evt.height);
        assert_eq!(snapshot.len(), 10);
        for (expected, evt) in snapshot.iter().enumerate() {
            assert_eq!(evt.height as usize, expected);
        }
    }

    #[test]
    fn order_store_applies_capacity() {
        let store = OrderStore::new();
        for idx in 0..(ORDER_STORE_CAPACITY as u64 + 5) {
            store.push(dummy_order_event(idx, &format!("tx{idx}")));
        }
        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), ORDER_STORE_CAPACITY);
        let first = snapshot.first().expect("should retain entries");
        assert_eq!(first.height, 5);
    }

    #[test]
    fn global_order_store_can_be_used_in_tests() {
        let _guard = GLOBAL_STORE_TEST_LOCK.lock().unwrap();
        let store = order_store();
        store.clear();
        store.push(dummy_order_event(99, "tx-global"));
        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].txid, "tx-global");
    }
}
