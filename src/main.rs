//! irohix: nixos machines hand each other store paths over iroh. Peers only move bytes, the main
//! cache's signature decides what is genuine. In unsafe mode the machines of a private swarm also
//! vouch for each other.
//!
//! nix -> [`http`] -> [`node`] -> [`swarm`] -> [`link`] ==iroh== [`link`] -> [`store`] + [`nar`]
//!                           `-> [`cache`] ==https== cache.nixos.org

mod cache;
mod http;
mod link;
mod nar;
mod narinfo;
mod nix32;
mod node;
mod store;
mod swarm;
#[cfg(test)]
mod tests;
mod unpack;

use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::unix::{fs::OpenOptionsExt, net::UnixDatagram},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Args, Parser, Subcommand};
use iroh::{RelayUrl, SecretKey, tls::CaTlsConfig};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};
use tracing::{info, warn};

use crate::{
    cache::MainCache,
    narinfo::{Trust, TrustedKey},
    node::Node,
    store::{Inventory, Stock, Store},
    swarm::{Keys, Options, Swarm},
};

/// Share nix store paths with your other machines. Only what cache.nixos.org signed, unless they are in unsafe mode
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Port of the local binary cache (TCP, localhost only) and of iroh (UDP)
    #[arg(long, default_value_t = 4764, global = true)]
    port: u16,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the service
    Daemon(Box<Daemon>),
    /// Show the connected machines
    Status,
    /// Print the key that signs what machines share in unsafe mode, for nix's `trusted-public-keys`
    PublicKey {
        /// File with the phrase of your private swarm
        #[arg(long)]
        swarm_file: PathBuf,
    },
}

#[derive(Args)]
struct Daemon {
    /// File with the phrase of your private swarm. Without one, irohix stays on the LAN and shares with every irohix there
    #[arg(long)]
    swarm_file: Option<PathBuf>,
    /// Share everything with the machines that do the same, not only what the main cache signed. Whoever knows the phrase can then run code as root on them
    #[arg(long = "unsafe")]
    everything: bool,
    /// Where to keep this machine's identity
    #[arg(long, default_value = "/var/lib/irohix")]
    state_dir: PathBuf,
    /// UDP port for finding machines on the LAN
    #[arg(long, default_value_t = 4765)]
    beacon_port: u16,
    /// Nix asks caches with a lower number first. cache.nixos.org has 40
    #[arg(long, default_value_t = 5)]
    priority: u32,
    /// Also move packages through relay servers when there is no direct connection
    #[arg(long)]
    allow_relay: bool,
    /// The cache that decides what is genuine
    #[arg(long, default_value = "https://cache.nixos.org")]
    cache_url: String,
    #[arg(long, default_value = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")]
    cache_key: String,
    /// Your own iroh relay instead of the public ones
    #[arg(long)]
    relay: Option<RelayUrl>,
    /// Your own iroh directory (pkarr) server instead of the public one
    #[arg(long, default_value = "https://dns.iroh.link/pkarr")]
    directory: reqwest::Url,
    /// Trusted HTTPS certificates
    #[arg(long, default_value = "/etc/ssl/certs/ca-certificates.crt")]
    ca_file: PathBuf,
    #[arg(long, default_value = "/nix/var/nix/db/db.sqlite", hide = true)]
    nix_db: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Status => status(cli.port),
        Command::PublicKey { swarm_file } => {
            let signer = Keys::new(Some(&read_phrase(&swarm_file)?), true)?.signer.context("no key")?;
            println!("{}", signer.public());
            Ok(())
        }
        Command::Daemon(options) => {
            let level =
                tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "error,irohix=info".into());
            // journald adds the time
            tracing_subscriber::fmt().with_env_filter(level).without_time().with_target(false).with_ansi(false).init();
            tokio::runtime::Runtime::new()?.block_on(daemon(cli.port, *options))
        }
    }
}

fn read_phrase(file: &Path) -> Result<String> {
    let text = fs::read_to_string(file).with_context(|| format!("can't read {}", file.display()))?;
    Ok(text.trim().to_owned())
}

async fn daemon(port: u16, options: Daemon) -> Result<()> {
    let phrase = options.swarm_file.as_deref().map(read_phrase).transpose()?;
    let keys = Keys::new(phrase.as_deref(), options.everything)?;
    let trust = Arc::new(Trust { cache: TrustedKey::parse(&options.cache_key)?, swarm: keys.signer.clone() });
    let store = Arc::new(Store::open(&options.nix_db, "/nix/store", trust.clone())?);
    let listener = http::listen(port).await?;

    let (publish, ours) = watch::channel(Stock::default());
    let inventory = store.inventory()?;
    let watched = store.clone();
    std::thread::spawn(move || keep_inventory(inventory, watched, publish));

    let options_swarm = Options {
        port,
        beacon_port: options.beacon_port,
        allow_relay: options.allow_relay,
        relay: options.relay,
        directory: options.directory,
        tls: trusted_certificates(&options.ca_file),
    };
    let swarm = Swarm::start(keys, identity(&options.state_dir)?, options_swarm, store, ours.clone()).await?;
    info!(
        "this is {}, {} swarm{}",
        swarm.endpoint.id().fmt_short(),
        if swarm.is_private() { "private" } else { "open" },
        if swarm.shares_everything() { ", unsafe mode" } else { "" }
    );
    let cache = MainCache::new(swarm::http_client(&swarm.endpoint)?, &options.cache_url, trust.cache.clone());
    let node = Arc::new(Node::new(swarm.clone(), cache, trust));
    tell_systemd("READY=1");

    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::select! {
        end = http::serve(listener, node, ours, options.priority) => end?,
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    // say goodbye, so peers don't have to wait for a timeout
    let _ = tokio::time::timeout(Duration::from_secs(4), swarm.endpoint.close()).await;
    Ok(())
}

/// Publishes the list of paths we offer, and every change to it.
fn keep_inventory(mut inventory: Inventory, store: Arc<Store>, publish: watch::Sender<Stock>) {
    let mut first = true;
    loop {
        match inventory.refresh(&store) {
            Ok(None) => {}
            Ok(Some(stock)) => {
                if std::mem::take(&mut first) {
                    info!("sharing {stock}");
                }
                publish.send_replace(stock);
            }
            Err(e) => warn!("can't read nix's database: {e:#}"),
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// This machine's secret key. Made once, then kept.
fn identity(dir: &Path) -> Result<SecretKey> {
    let file = dir.join("identity");
    if let Ok(bytes) = fs::read(&file) {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| anyhow!("{} is damaged", file.display()))?;
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    fs::create_dir_all(dir)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .and_then(|mut file| file.write_all(&key.to_bytes()))
        .with_context(|| format!("can't write {}", file.display()))?;
    Ok(key)
}

/// The system's certificates, so that `security.pki` settings count here too.
fn trusted_certificates(file: &Path) -> CaTlsConfig {
    let certificates: Vec<_> =
        CertificateDer::pem_file_iter(file).map(|all| all.filter_map(Result::ok).collect()).unwrap_or_default();
    if certificates.is_empty() {
        warn!("no certificates in {}, using built-in ones", file.display());
        return CaTlsConfig::embedded();
    }
    CaTlsConfig::custom_roots(certificates)
}

fn tell_systemd(state: &str) {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET")
        && let Ok(sender) = UnixDatagram::unbound()
    {
        let _ = sender.send_to(state.as_bytes(), socket);
    }
}

fn status(port: u16) -> Result<()> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).context("irohix is not running")?;
    stream.write_all(b"GET /status HTTP/1.0\r\n\r\n")?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").context("strange answer")?;
    ensure!(head.contains(" 200 "), "port {port} is not irohix");
    print!("{body}");
    Ok(())
}
