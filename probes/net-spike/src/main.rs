use freenet_test_network::{FreenetBinary, TestNetwork};
use std::{path::PathBuf, time::Duration};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let bin = std::env::var("FREENET_BIN").unwrap_or_else(|_| "/home/maciej/.local/bin/freenet".into());
    println!("starting 1 gateway + 2 peers with {bin}");
    let net = TestNetwork::builder()
        .gateways(1)
        .peers(2)
        .binary(FreenetBinary::Path(PathBuf::from(bin)))
        .preserve_temp_dirs_on_failure(true)
        .build()
        .await?;
    println!("READY run_root={}", net.run_root().display());
    for i in 0..3 {
        let peer = if i == 0 { net.gateway(0) } else { net.peer(i - 1) };
        println!("node {} id={} ws={} data={}", i, peer.id(), peer.ws_url(), peer.data_dir_path().display());
    }
    println!("CONNECTED count={}", net.gateway(0).ws_url());
    tokio::time::sleep(Duration::from_secs(15)).await;
    println!("done");
    Ok(())
}
