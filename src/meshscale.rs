use meshscale::capsule;
mod config;
mod http2;
mod http3;
mod router;
mod tls;
mod tunnel;

use anyhow::{Context, Result, ensure};
use config::{Access, Config};
use std::{
    os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
    time::timeout,
};

fn peers_path() -> PathBuf {
    PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY").unwrap_or_else(|| "/run/meshscale".into()))
        .join("peers.sock")
}

// A private runtime directory, not an HTTP management endpoint or a stale status file.
async fn peers(hub: Arc<router::Hub>) -> Result<()> {
    let path = peers_path();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path.parent().unwrap())?;
    if let Err(e) = UnixStream::connect(&path).await
        && e.kind() == std::io::ErrorKind::ConnectionRefused
        && std::fs::symlink_metadata(&path)?.file_type().is_socket()
    {
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let status = hub.peers();
        let _ = timeout(Duration::from_secs(1), stream.write_all(status.as_bytes())).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: meshscale SERVER.json | peers";
    let file = args.next().context(usage)?;
    ensure!(args.next().is_none(), usage);
    if file == "peers" {
        use std::io::Read;
        let mut socket = std::os::unix::net::UnixStream::connect(peers_path())
            .context("connect to server peers socket (check RUNTIME_DIRECTORY and permissions)")?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut status = String::new();
        socket.read_to_string(&mut status)?;
        print!("{status}");
        return Ok(());
    }
    let cfg: Config = serde_json::from_slice(&std::fs::read(file).context("read server config")?)
        .context("parse server config")?;
    let access = Access::new(&cfg)?;
    let hub = router::Hub::new(cfg, access).context("initialize mesh router")?;
    // Status access must never take down forwarding.
    let status = hub.clone();
    tokio::spawn(async move {
        if let Err(e) = peers(status).await {
            eprintln!("{} local peers socket unavailable: {e:#}", router::now());
        }
    });
    tokio::select! {
        r = http3::serve(hub.clone()) => r.context("HTTP/3 listener"),
        r = http2::serve(hub.clone()) => r.context("HTTP/2 listener"),
        r = hub.read_tun() => r.context("TUN read"),
        r = tokio::signal::ctrl_c() => Ok(r?),
    }
}
