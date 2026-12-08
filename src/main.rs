use meshscale::capsule;
mod config;
mod http2;
mod l4;
mod router;
mod server;
mod tls;
mod tunnel;

use anyhow::{Context, Result, ensure};
use config::{Access, Config};

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let file = args.next().context("usage: meshscale SERVER.json")?;
    ensure!(args.next().is_none(), "usage: meshscale SERVER.json");
    let cfg: Config = serde_json::from_slice(&std::fs::read(file).context("read server config")?)
        .context("parse server config")?;
    let access = Access::new(&cfg)?;
    let hub = router::Hub::new(cfg, access).context("initialize mesh router")?;
    tokio::select! {
        r = server::serve(hub.clone()) => r.context("HTTP/3 listener"),
        r = http2::serve(hub.clone()) => r.context("HTTP/2 listener"),
        r = hub.read_tun() => r.context("TUN read"),
        r = tokio::signal::ctrl_c() => Ok(r?),
    }
}
