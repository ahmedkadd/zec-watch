use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use http::Uri;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::Request;

#[allow(clippy::all)]
pub mod walletrpc {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

use walletrpc::{
    compact_tx_streamer_client::CompactTxStreamerClient, ChainSpec, RawTransaction, TxFilter,
};

pub type LightwalletdClient = CompactTxStreamerClient<Channel>;

pub async fn latest_height(uri: &str) -> Result<u64> {
    let mut client = connect_lightwalletd(uri).await?;
    fetch_latest_height(&mut client).await
}

pub async fn fetch_latest_height(client: &mut LightwalletdClient) -> Result<u64> {
    let resp = client
        .get_latest_block(Request::new(ChainSpec::default()))
        .await?;
    Ok(resp.into_inner().height)
}

pub async fn connect_lightwalletd(uri: &str) -> Result<LightwalletdClient> {
    let endpoint = build_endpoint(uri)?;
    let channel = endpoint.connect().await?;
    Ok(CompactTxStreamerClient::new(channel))
}

pub async fn fetch_full_transaction(
    client: &mut LightwalletdClient,
    txid_le: &[u8],
) -> Result<RawTransaction> {
    let filter = TxFilter {
        block: None,
        index: 0,
        hash: txid_le.to_vec(),
    };
    let response = client
        .get_transaction(Request::new(filter))
        .await
        .context("failed to request full transaction")?;
    Ok(response.into_inner())
}

fn build_endpoint(uri: &str) -> Result<Endpoint> {
    let parsed: Uri = uri
        .parse()
        .map_err(|e| anyhow!("failed to parse URI '{uri}': {e}"))?;
    let host = parsed
        .host()
        .ok_or_else(|| anyhow!("no host component in URI '{uri}'"))?;
    let tls = ClientTlsConfig::new().domain_name(host);
    let endpoint = Endpoint::from_shared(uri.to_string())?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .tcp_nodelay(true);
    Ok(endpoint)
}
