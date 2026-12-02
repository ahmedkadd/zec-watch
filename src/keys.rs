use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use bech32::{self, FromBase32, Variant};
use hex::encode as hex_encode;
use orchard::{
    keys::{
        FullViewingKey as OrchardFullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey,
    },
    Address as OrchardAddress,
};
use rand::{rngs::OsRng, RngCore};
use zcash_address::unified::{self, Encoding, Fvk, Revision, Uitem};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::{
    consensus::{NetworkType, MAIN_NETWORK, TEST_NETWORK},
    constants::mainnet::COIN_TYPE as MAINNET_COIN_TYPE,
};
use zip32::AccountId;

/// Parsed Orchard viewing key material ready for fast trial decryption.
///
/// Only viewing keys (never spending keys) are held during scanning.
pub struct OrchardKeyMaterial {
    pub fvk: OrchardFullViewingKey,
    pub prepared_ivk: PreparedIncomingViewingKey,
    pub network: NetworkType,
}

impl OrchardKeyMaterial {
    /// Derive the default external Unified Address (diversifier index 0) for this viewing key.
    pub fn default_unified_address(&self) -> Result<String> {
        let addr = self.fvk.address_at(0u32, Scope::External);
        let receiver = unified::Receiver::Orchard(addr.to_raw_address_bytes());
        let ua = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
            .context("failed to construct unified address from Orchard receiver")?;
        Ok(ua.encode(&self.network))
    }
}

pub struct TestWallet {
    pub seed: [u8; 32],
    pub ua: String,
    pub ufvk: String,
    pub fvk_hex: String,
}

/// Parse a Zcash Unified Full Viewing Key (`uview...`), Bech32m Orchard FVK (`zxviews...`),
/// or raw 96-byte hex Orchard FVK into a `PreparedIncomingViewingKey`.
pub fn parse_orchard_key(input: &str) -> Result<OrchardKeyMaterial> {
    if let Some((ufvk, network)) = try_decode_ufvk(input) {
        let fvk = ufvk
            .orchard()
            .ok_or_else(|| anyhow!("UFVK does not contain an Orchard component"))?
            .clone();
        let ivk = fvk.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            fvk,
            network,
        });
    }

    if let Some((bytes, network)) = decode_orchard_fvk_from_bech32(input)? {
        let fvk = OrchardFullViewingKey::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("invalid Orchard full viewing key bytes"))?;
        let ivk = fvk.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            fvk,
            network,
        });
    }

    if let Some(bytes) = decode_orchard_fvk_from_hex(input)? {
        let fvk = OrchardFullViewingKey::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("invalid Orchard full viewing key hex"))?;
        let ivk = fvk.to_ivk(Scope::External);
        return Ok(OrchardKeyMaterial {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            fvk,
            network: NetworkType::Main,
        });
    }

    Err(anyhow!(
        "unable to parse UFVK or Orchard FVK from provided input"
    ))
}

fn try_decode_ufvk(input: &str) -> Option<(UnifiedFullViewingKey, NetworkType)> {
    if let Ok(ufvk) = UnifiedFullViewingKey::decode(&MAIN_NETWORK, input) {
        return Some((ufvk, NetworkType::Main));
    }
    if let Ok(ufvk) = UnifiedFullViewingKey::decode(&TEST_NETWORK, input) {
        return Some((ufvk, NetworkType::Test));
    }
    None
}

fn decode_orchard_fvk_from_bech32(input: &str) -> Result<Option<([u8; 96], NetworkType)>> {
    let Ok((hrp, data, variant)) = bech32::decode(input) else {
        return Ok(None);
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
        "zxviews" => NetworkType::Main,
        "zxviewtestsapling" => NetworkType::Test,
        "zxviewregtestsapling" => NetworkType::Regtest,
        _ => {
            return Err(anyhow!(
                "unrecognized Orchard FVK HRP '{hrp}': expected zxviews*"
            ));
        }
    };
    let bytes: [u8; 96] = raw
        .try_into()
        .expect("length checked to be exactly 96 bytes");
    Ok(Some((bytes, network)))
}

fn decode_orchard_fvk_from_hex(input: &str) -> Result<Option<[u8; 96]>> {
    let candidate = input.strip_prefix("0x").unwrap_or(input);
    if candidate.len() != 192 {
        return Ok(None);
    }
    let decoded = hex::decode(candidate).context("invalid hex encoding for Orchard FVK")?;
    let bytes: [u8; 96] = decoded
        .try_into()
        .map_err(|_| anyhow!("invalid Orchard FVK length"))?;
    Ok(Some(bytes))
}

pub fn encode_receiver(addr: OrchardAddress, network: NetworkType) -> String {
    let raw = addr.to_raw_address_bytes();
    let receiver = unified::Receiver::Orchard(raw);
    match unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)]) {
        Ok(ua) => ua.encode(&network),
        Err(_) => format!("orchard:0x{}", hex_encode(raw)),
    }
}

pub fn derive_wallet_from_seed(seed: [u8; 32]) -> Result<TestWallet> {
    let account =
        AccountId::try_from(0u32).map_err(|_| anyhow!("account 0 is not a valid account id"))?;
    let spending_key = SpendingKey::from_zip32_seed(&seed, MAINNET_COIN_TYPE, account)
        .map_err(|e| anyhow!("failed to derive Orchard spending key from seed: {e:?}"))?;
    let fvk = OrchardFullViewingKey::from(&spending_key);

    let receiver =
        unified::Receiver::Orchard(fvk.address_at(0u32, Scope::External).to_raw_address_bytes());
    let ua = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
        .context("failed to construct unified address from Orchard receiver")?
        .encode(&NetworkType::Main);

    let orchard_fvk_bytes = fvk.to_bytes();
    let ufvk_container = unified::Ufvk::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Fvk::Orchard(orchard_fvk_bytes))],
    )
    .context("failed to construct unified viewing key container")?;
    let ufvk_encoded = ufvk_container.encode(&NetworkType::Main);
    UnifiedFullViewingKey::decode(&MAIN_NETWORK, &ufvk_encoded)
        .map_err(|e| anyhow!("generated UFVK failed to round-trip via decode: {e}"))?;

    Ok(TestWallet {
        seed,
        ua,
        ufvk: ufvk_encoded,
        fvk_hex: hex_encode(orchard_fvk_bytes),
    })
}

pub fn run_keys() -> Result<()> {
    let wallet = load_or_create_mainnet_wallet()?;
    println!("network=main");
    println!("orchard_ua={}", wallet.ua);
    println!("ufvk={}", wallet.ufvk);
    println!("orchard_fvk_hex={}", wallet.fvk_hex);
    // Test utility only: seed is stored unencrypted on disk for throwaway demo wallets.
    println!("secret_seed_hex={}", hex_encode(wallet.seed));
    Ok(())
}

fn load_or_create_mainnet_wallet() -> Result<TestWallet> {
    let path = wallet_file_path()?;
    if path.exists() {
        let contents = fs::read_to_string(&path)
            .with_context(|| format!("failed to read wallet file {}", path.display()))?;
        let seed = parse_wallet_file(&contents)?;
        eprintln!("loaded existing test wallet from {}", path.display());
        derive_wallet_from_seed(seed)
    } else {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create wallet directory {}", dir.display()))?;
        }
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let wallet = derive_wallet_from_seed(seed)?;
        write_wallet_file(&path, &wallet)?;
        eprintln!(
            "created new mainnet test wallet at {} (0600 permissions, plaintext test seed)",
            path.display()
        );
        Ok(wallet)
    }
}

fn write_wallet_file(path: &Path, wallet: &TestWallet) -> Result<()> {
    let data = format!(
        "network=main\nseed_hex={}\norchard_ua={}\nufvk={}\norchard_fvk_hex={}\n",
        hex_encode(wallet.seed),
        wallet.ua,
        wallet.ufvk,
        wallet.fvk_hex,
    );
    fs::write(path, data)
        .with_context(|| format!("failed to write wallet file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
    }
    Ok(())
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
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("wallet seed_hex must be 32 bytes, found {}", v.len()))?;
    Ok(seed)
}

fn wallet_file_path() -> Result<PathBuf> {
    let home =
        env::var("HOME").context("HOME environment variable is not set; cannot locate wallet")?;
    Ok(PathBuf::from(home).join(".zec-watch/wallet-mainnet.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_and_parse_ufvk_round_trip() {
        let wallet = derive_wallet_from_seed([0x42u8; 32]).expect("derive wallet");
        assert!(wallet.ua.starts_with("u1"));
        assert!(wallet.ufvk.starts_with("uview1"));

        let parsed = parse_orchard_key(&wallet.ufvk).expect("parse UFVK");
        assert_eq!(parsed.network, NetworkType::Main);
        assert_eq!(
            parsed.default_unified_address().expect("default UA"),
            wallet.ua
        );

        let parsed_hex = parse_orchard_key(&wallet.fvk_hex).expect("parse raw FVK hex");
        assert_eq!(
            parsed_hex.default_unified_address().expect("default UA"),
            wallet.ua
        );
    }
}
