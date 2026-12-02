mod keys;
mod memo;
mod rpc;
mod scanner;
mod wall;

use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::memo::{NoteStore, OrderStore};
use crate::scanner::ScanConfig;

#[derive(Parser, Debug)]
#[command(
    name = "zec-watch",
    about = "Scan and decrypt Zcash Orchard shielded notes and memos via lightwalletd"
)]
struct Cli {
    /// Lightwalletd gRPC URI (https://host:port)
    #[arg(
        long = "lwd",
        visible_alias = "lwd-uri",
        default_value = "https://zec.rocks:443"
    )]
    lwd: String,

    /// Verbose diagnostic logging to stderr
    #[arg(long, short = 'v')]
    verbose: bool,

    /// Emit memo events as JSON lines on stdout
    #[arg(long, global = true)]
    json: bool,

    /// Continuously follow new blocks and stream memo events
    #[arg(long, global = true)]
    follow: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a block range for Orchard memos recoverable with a (U)FVK
    Memos {
        /// Unified or Orchard Full Viewing Key (uview... / zxviews... / 96-byte hex)
        #[arg(long = "ufvk")]
        ufvk: String,
        /// Inclusive start block height (defaults to end - 500)
        #[arg(long)]
        start: Option<u64>,
        /// Inclusive end block height (defaults to latest - min_confirms)
        #[arg(long)]
        end: Option<u64>,
        /// Minimum confirmations when scanning up to chain tip
        #[arg(long = "min-confirms", default_value_t = 3)]
        min_confirms: u32,
        /// Fetch full transactions for every Orchard tx instead of filtering via compact trial decryption
        #[arg(long = "fetch-all")]
        fetch_all: bool,
    },

    /// Generate or load a local mainnet test Orchard Unified Address and UFVK
    Keys,

    /// Run a live shielded memo wall HTTP server backed by an Orchard viewing key
    Wall {
        /// Unified or Orchard Full Viewing Key (uview... / zxviews... / 96-byte hex)
        #[arg(long = "ufvk")]
        ufvk: String,
        /// Shielded Unified Address to display (defaults to address index 0 derived from UFVK)
        #[arg(long = "address")]
        address: Option<String>,
        /// HTTP bind address (host:port)
        #[arg(long = "bind", default_value = "127.0.0.1:8080")]
        bind: String,
        /// Minimum confirmations before displaying notes
        #[arg(long = "min-confirms", default_value_t = 0)]
        min_confirms: u32,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Memos {
            ufvk,
            start,
            end,
            min_confirms,
            fetch_all,
        }) => {
            let key = keys::parse_orchard_key(&ufvk)?;
            if cli.verbose {
                eprintln!(
                    "parsed Orchard viewing key: network={:?}, scope=external",
                    key.network
                );
                eprintln!("connecting to {}", cli.lwd);
            }
            let mut client = rpc::connect_lightwalletd(&cli.lwd).await?;
            let config = ScanConfig {
                min_confirms: u64::from(min_confirms),
                verbose: cli.verbose,
                json: cli.json,
                fetch_all,
                note_store: Arc::new(NoteStore::new()),
                order_store: Arc::new(OrderStore::new()),
            };
            if cli.follow {
                if end.is_some() {
                    eprintln!("warning: --end is ignored when --follow is set");
                }
                scanner::run_following_scan(&mut client, &key, start, &config).await?;
            } else {
                scanner::run_single_scan(&mut client, &key, start, end, &config).await?;
            }
        }
        Some(Commands::Keys) => {
            keys::run_keys()?;
        }
        Some(Commands::Wall {
            ufvk,
            address,
            bind,
            min_confirms,
        }) => {
            wall::run_wall(
                &cli.lwd,
                &ufvk,
                address,
                None,
                u64::from(min_confirms),
                &bind,
                cli.verbose,
            )
            .await?;
        }
        None => {
            if cli.verbose {
                eprintln!("connecting to {}", cli.lwd);
            }
            let height = rpc::latest_height(&cli.lwd).await?;
            println!("height={height} uri={}", cli.lwd);
        }
    }
    Ok(())
}
