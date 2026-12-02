use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{extract::State, response::Html, routing::get, Json, Router};

use crate::keys::parse_orchard_key;
use crate::memo::{NoteEvent, NoteStore, OrderStore};
use crate::rpc::connect_lightwalletd;
use crate::scanner::{run_following_scan, ScanConfig};

#[derive(Clone)]
struct WallState {
    wall_addr: Arc<String>,
    notes: Arc<NoteStore>,
}

pub async fn run_wall(
    uri: &str,
    key_input: &str,
    address: Option<String>,
    start: Option<u64>,
    min_confirms: u64,
    bind: &str,
    verbose: bool,
) -> Result<()> {
    let key = parse_orchard_key(key_input)?;
    let display_addr = match address {
        Some(addr) => addr,
        None => key.default_unified_address()?,
    };
    if verbose {
        eprintln!(
            "parsed Orchard viewing key: network={:?}, display_addr={display_addr}",
            key.network
        );
    }

    let mut client = connect_lightwalletd(uri).await?;
    let note_store = Arc::new(NoteStore::new());
    let order_store = Arc::new(OrderStore::new());

    let state = WallState {
        wall_addr: Arc::new(display_addr),
        notes: Arc::clone(&note_store),
    };
    let bind_addr = bind.to_string();
    let server_handle = tokio::spawn(async move { start_http_server(bind_addr, state).await });

    let config = ScanConfig {
        min_confirms,
        verbose,
        json: false,
        fetch_all: false,
        note_store,
        order_store,
    };
    let scan_result = run_following_scan(&mut client, &key, start, &config).await;
    server_handle.abort();
    let _ = server_handle.await;
    scan_result
}

async fn start_http_server(bind: String, state: WallState) -> Result<()> {
    let addr: SocketAddr = bind.parse().context("invalid bind address")?;
    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/events", get(get_events))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("ZecWall HTTP server listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn serve_index(State(state): State<WallState>) -> Html<String> {
    let addr_json =
        serde_json::to_string(state.wall_addr.as_str()).unwrap_or_else(|_| "\"\"".to_string());
    Html(HTML_TEMPLATE.replace("__WALL_ADDR_JSON__", &addr_json))
}

async fn get_events(State(state): State<WallState>) -> Json<Vec<NoteEvent>> {
    Json(state.notes.snapshot())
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
      h1 { color: #333; }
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
      Send shielded ZEC with a memo to appear on this wall. Messages are
      decrypted locally via an Orchard viewing key.
    </p>

    <div class="address-box">
      <strong>Send to:</strong><br />
      <code id="addr"></code>
    </div>

    <h2>Top Donations</h2>
    <div id="top-donations"><p style="color: #999;">Loading...</p></div>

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
          container.innerHTML = '<p style="color: #999;">No messages yet.</p>';
          return;
        }
        container.innerHTML = '';
        events.slice().reverse().forEach((ev) => container.appendChild(createNoteCard(ev)));
      }

      function renderTopDonations(events) {
        const container = document.getElementById('top-donations');
        const donations = events
          .filter((ev) => (ev.value_zat || 0) > 0)
          .sort((a, b) => (b.value_zat - a.value_zat) || (b.height - a.height))
          .slice(0, 3);
        if (donations.length === 0) {
          container.innerHTML = '<p style="color: #999;">No paid donations yet.</p>';
          return;
        }
        container.innerHTML = '';
        donations.forEach((ev) => container.appendChild(createNoteCard(ev)));
      }

      function createNoteCard(ev) {
        const div = document.createElement('div');
        div.className = 'note';
        const memoHtml = ev.memo
          ? `<div class="memo">${escapeHtml(ev.memo)}</div>`
          : `<div class="memo no-memo">No memo</div>`;
        const txLink = `<a href="https://mainnet.zcashexplorer.app/transactions/${ev.txid}" target="_blank" rel="noopener noreferrer">tx ${(ev.txid || '').slice(0, 8)}&hellip;</a>`;
        div.innerHTML = `<div class="meta">Block ${ev.height} &middot; ${(ev.value_zat / 1e8).toFixed(8)} ZEC &middot; ${txLink}</div>${memoHtml}`;
        return div;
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
