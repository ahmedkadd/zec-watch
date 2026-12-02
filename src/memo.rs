use std::collections::VecDeque;
use std::sync::Mutex;

use anyhow::Result;
use hex::encode as hex_encode;
use serde::Serialize;

pub const STORE_CAPACITY: usize = 1000;

pub struct RecoveredMemo {
    pub value: i64,
    pub receiver: String,
    pub memo_raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrderFields {
    pub sku: String,
    pub email: String,
    pub qty: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrderEvent {
    pub height: u64,
    pub txid: String,
    pub value_zat: i64,
    pub receiver: String,
    pub fields: OrderFields,
}

#[derive(Clone, Debug, Serialize)]
pub struct NoteEvent {
    pub height: u64,
    pub txid: String,
    pub value_zat: i64,
    pub memo: Option<String>,
    pub receiver: String,
}

#[derive(Serialize)]
pub struct MemoEvent {
    pub height: u64,
    pub txid: String,
    pub value_zat: i64,
    pub receiver: String,
    pub memo_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sku: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qty: Option<u64>,
}

/// Thread-safe bounded ring buffer for recovered order memos.
pub struct OrderStore {
    buffer: Mutex<VecDeque<OrderEvent>>,
}

impl OrderStore {
    pub fn new() -> Self {
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(STORE_CAPACITY)),
        }
    }

    pub fn push(&self, event: OrderEvent) {
        let mut guard = self.buffer.lock().expect("order store mutex poisoned");
        guard.push_back(event);
        if guard.len() > STORE_CAPACITY {
            guard.pop_front();
        }
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> Vec<OrderEvent> {
        let guard = self.buffer.lock().expect("order store mutex poisoned");
        guard.iter().cloned().collect()
    }
}

/// Thread-safe bounded ring buffer for recovered shielded notes served by ZecWall.
pub struct NoteStore {
    buffer: Mutex<VecDeque<NoteEvent>>,
}

impl NoteStore {
    pub fn new() -> Self {
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(STORE_CAPACITY)),
        }
    }

    pub fn push(&self, event: NoteEvent) {
        let mut guard = self.buffer.lock().expect("note store mutex poisoned");
        guard.push_back(event);
        if guard.len() > STORE_CAPACITY {
            guard.pop_front();
        }
    }

    pub fn snapshot(&self) -> Vec<NoteEvent> {
        let guard = self.buffer.lock().expect("note store mutex poisoned");
        guard.iter().cloned().collect()
    }
}

/// Format a Zcash 512-byte memo buffer by trimming trailing NUL padding.
/// Returns `None` for empty/all-zero memos, UTF-8 text if printable, or `0x...` hex otherwise.
pub fn format_memo(memo: &[u8]) -> Option<String> {
    let end = memo.iter().rposition(|&b| b != 0).map(|idx| idx + 1)?;
    let trimmed = &memo[..end];
    match std::str::from_utf8(trimmed) {
        Ok(text) if text.chars().all(is_printable_char) => Some(text.to_string()),
        _ => Some(format!("0x{}", hex_encode(trimmed))),
    }
}

fn is_printable_char(ch: char) -> bool {
    !ch.is_control() || matches!(ch, '\r' | '\n' | '\t')
}

/// Format a canonical little-endian Zcash txid into big-endian display hex used by explorers.
pub fn format_txid(bytes_le: &[u8]) -> String {
    if bytes_le.is_empty() {
        "unknown".to_string()
    } else {
        let reversed: Vec<u8> = bytes_le.iter().copied().rev().collect();
        hex_encode(reversed)
    }
}

pub fn parse_order_memo(memo: &str) -> Option<OrderFields> {
    let mut sku = None;
    let mut email = None;
    let mut qty = None;

    for segment in memo.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((raw_key, raw_value)) = segment.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "sku" => sku = Some(value.to_string()),
            "email" => email = Some(value.to_string()),
            "qty" => qty = Some(value.parse::<u64>().ok()?),
            _ => {}
        }
    }

    Some(OrderFields {
        sku: sku?,
        email: email.unwrap_or_default(),
        qty: qty?,
    })
}

pub fn build_memo_event(
    height: u64,
    txid: &str,
    record: &RecoveredMemo,
) -> (MemoEvent, Option<OrderFields>) {
    let order_fields = record.memo_raw.as_deref().and_then(parse_order_memo);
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

pub fn emit_memo_output(
    json: bool,
    height: u64,
    txid: &str,
    record: RecoveredMemo,
    note_store: &NoteStore,
    order_store: &OrderStore,
) -> Result<()> {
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
        order_store.push(order_event);
        eprintln!("ORDER_EVENT: {serialized}");
    }

    note_store.push(NoteEvent {
        height,
        txid: txid.to_owned(),
        value_zat: value,
        memo: memo_raw.clone(),
        receiver: receiver.clone(),
    });

    if json {
        println!("{}", serde_json::to_string(&event)?);
    } else {
        let memo_display = memo_raw.unwrap_or_default();
        println!(
            "height={height} txid={txid} valueZat={value} memo={memo_display} receiver={receiver}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn recovered_memo_with_bytes(bytes: &[u8]) -> RecoveredMemo {
        RecoveredMemo {
            value: 123,
            receiver: "u1dummy".to_string(),
            memo_raw: format_memo(bytes),
        }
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
    fn format_txid_reverses_little_endian_bytes() {
        assert_eq!(format_txid(&[0x01, 0xab, 0xff]), "ffab01");
        assert_eq!(format_txid(&[]), "unknown");
    }

    #[test]
    fn memoless_notes_emit_events() {
        let record = recovered_memo_with_bytes(&[0u8; 512]);
        assert!(record.memo_raw.is_none());
        let (event, order_fields) = build_memo_event(1, "tx-zero", &record);
        assert!(order_fields.is_none());
        let json = serde_json::to_string(&event).expect("serialize");
        assert!(json.contains("\"memo_raw\":null"));

        let notes = NoteStore::new();
        let orders = OrderStore::new();
        emit_memo_output(true, 1, "tx-zero", record, &notes, &orders).expect("emit");
        assert!(orders.snapshot().is_empty());
        assert_eq!(notes.snapshot().len(), 1);
    }

    #[test]
    fn short_binary_memo_emits_hex_and_no_order() {
        let record = recovered_memo_with_bytes(&[0xf6u8]);
        assert_eq!(record.memo_raw.as_deref(), Some("0xf6"));
        let (event, order_fields) = build_memo_event(2, "tx-short", &record);
        assert_eq!(event.memo_raw.as_deref(), Some("0xf6"));
        assert!(order_fields.is_none());

        let notes = NoteStore::new();
        let orders = OrderStore::new();
        emit_memo_output(true, 2, "tx-short", record, &notes, &orders).expect("emit");
        assert!(orders.snapshot().is_empty());
    }

    #[test]
    fn parse_order_memo_cases() {
        let full = parse_order_memo("sku=ZEC-HOODIE-BLK-M;email=buyer@example.com;qty=2")
            .expect("full order");
        assert_eq!(full.sku, "ZEC-HOODIE-BLK-M");
        assert_eq!(full.email, "buyer@example.com");
        assert_eq!(full.qty, 2);

        let mixed =
            parse_order_memo("qty=5;SKU=TEST123;email=buyer@example.com").expect("mixed order");
        assert_eq!(mixed.sku, "TEST123");
        assert_eq!(mixed.qty, 5);

        let no_email = parse_order_memo("SKU=NOEMAIL;qty=1").expect("order without email");
        assert_eq!(no_email.email, "");

        assert!(parse_order_memo("sku=foo;qty=bar").is_none());
        assert!(parse_order_memo("hello world").is_none());
    }

    #[test]
    fn order_store_preserves_order_capacity_and_thread_safety() {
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
        assert_eq!(store.snapshot().len(), 10);

        let bounded = OrderStore::new();
        for idx in 0..(STORE_CAPACITY as u64 + 5) {
            bounded.push(dummy_order_event(idx, &format!("tx{idx}")));
        }
        let snapshot = bounded.snapshot();
        assert_eq!(snapshot.len(), STORE_CAPACITY);
        assert_eq!(snapshot[0].height, 5);
    }
}
