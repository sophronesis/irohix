//! Finds the other machines, stays connected to them, and picks the one to ask.
//!
//! - On a LAN every machine calls out its id on each of its networks. No server involved.
//! - Members of a private swarm (one with a phrase) also meet across the internet, through one
//!   small record on the directory server iroh uses anyway.
//!
//! Everybody connects to everybody. That is fine for the handful of machines this is made for.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, ensure};
use if_addrs::{IfAddr, Ifv4Addr, get_if_addrs};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr,
    address_lookup::pkarr::{PkarrPublisher, PkarrResolver},
    endpoint::{BindOpts, Connection, Incoming, IncomingAddr, PortmapperConfig, QuicTransportConfig, Side, presets},
    tls::CaTlsConfig,
};
use iroh_dns::pkarr::SignedPacket;
use tokio::{
    net::UdpSocket,
    sync::{Notify, Semaphore, watch},
    time::{sleep, timeout},
};
use tracing::{debug, info, warn};

use crate::{
    link::{ALPN, Hello, Link, prove},
    narinfo::Signer,
    nix32::short,
    store::{Stock, Store},
};

/// Uploads at a time, all peers together. Nix asks for 16 paths at once.
const UPLOADS: usize = 32;
const MAX_LINKS: usize = 100;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Everything two machines need to have in common to find and accept each other.
pub struct Keys {
    pub proof: [u8; 32],
    beacon: [u8; 32],
    /// Signs the record in the internet directory. `None`: no phrase, so stay on the LAN.
    directory: Option<SecretKey>,
    /// Signs the paths the main cache does not know. `None`: not in unsafe mode, don't share them.
    pub signer: Option<Signer>,
}

impl Keys {
    /// Without a phrase, all machines without a phrase form one open swarm per LAN.
    ///
    /// `everything` is unsafe mode. Then nix installs whatever these keys signed, so the phrase is
    /// worth as much as the root password.
    pub fn new(phrase: Option<&str>, everything: bool) -> Result<Self> {
        let mut seed = [0; 32];
        ensure!(phrase.is_some() || !everything, "unsafe mode needs a swarm phrase, or anybody could join");
        if let Some(phrase) = phrase {
            let least = if everything { 20 } else { 12 };
            ensure!(phrase.chars().count() >= least, "the swarm phrase is too short, use at least {least} characters");
            // slow on purpose: others can test guesses against what we send out
            argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2::Params::new(64 * 1024, 3, 1, None).map_err(|e| anyhow!("{e}"))?,
            )
            .hash_password_into(phrase.as_bytes(), b"irohix swarm v1", &mut seed)
            .map_err(|e| anyhow!("{e}"))?;
        }
        Ok(Self {
            proof: blake3::derive_key("irohix v1 proof", &seed),
            beacon: blake3::derive_key("irohix v1 beacon", &seed),
            directory: phrase.map(|_| SecretKey::from_bytes(&blake3::derive_key("irohix v1 directory", &seed))),
            signer: everything.then(|| {
                Signer::new("irohix-swarm-1", SecretKey::from_bytes(&blake3::derive_key("irohix v1 signature", &seed)))
            }),
        })
    }

    pub fn is_private(&self) -> bool {
        self.directory.is_some()
    }
}

pub struct Options {
    pub port: u16,
    pub beacon_port: u16,
    pub allow_relay: bool,
    /// Own servers instead of the ones n0 runs.
    pub relay: Option<RelayUrl>,
    pub directory: reqwest::Url,
    pub tls: CaTlsConfig,
}

pub struct Swarm {
    pub endpoint: Endpoint,
    keys: Keys,
    allow_relay: bool,
    hello: Hello,
    store: Arc<Store>,
    ours: watch::Receiver<Stock>,
    uploads: Arc<Semaphore>,
    links: RwLock<Vec<Arc<Link>>>,
    contacts: Mutex<HashMap<EndpointId, Contact>>,
    /// Wakes the visitor of the directory when our networks change.
    moved: Notify,
}

/// A machine we heard of and want to be connected to.
struct Contact {
    addr: EndpointAddr,
    heard: Instant,
    dial_at: Instant,
    pause: Duration,
}

const FIRST_PAUSE: Duration = Duration::from_secs(20);
const LAST_PAUSE: Duration = Duration::from_secs(300);
/// Forget a machine nobody has mentioned for this long.
const FORGET: Duration = Duration::from_secs(3 * 3600);

impl Swarm {
    pub async fn start(
        keys: Keys,
        secret: SecretKey,
        options: Options,
        store: Arc<Store>,
        ours: watch::Receiver<Stock>,
    ) -> Result<Arc<Self>> {
        let transport = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(128u32.into())
            .max_concurrent_uni_streams(1u32.into())
            .stream_receive_window((4u32 << 20).into())
            .receive_window((32u32 << 20).into())
            .build();
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .alpns(vec![ALPN.to_vec()])
            .transport_config(transport)
            .ca_tls_config(options.tls)
            .bind_addr((Ipv4Addr::UNSPECIFIED, options.port))
            .map_err(|e| anyhow!("{e}"))?
            .bind_addr_with_opts((Ipv6Addr::UNSPECIFIED, options.port), BindOpts::default().set_is_required(false))
            .map_err(|e| anyhow!("{e}"))?;
        builder = if keys.is_private() {
            builder
                .relay_mode(options.relay.map_or(RelayMode::Default, |url| RelayMode::custom([url])))
                .address_lookup(PkarrPublisher::builder(options.directory.clone()))
                .address_lookup(PkarrResolver::builder(options.directory.clone()))
        } else {
            // never leaves the LAN: no relay, no directory, no holes in the router
            builder.relay_mode(RelayMode::Disabled).portmapper_config(PortmapperConfig::Disabled)
        };
        let endpoint = builder.bind().await.map_err(|e| anyhow!("can't open UDP port {}: {e:#}", options.port))?;

        let swarm = Arc::new(Self {
            endpoint,
            allow_relay: options.allow_relay,
            hello: Hello { run: rand::random(), everything: keys.signer.is_some() },
            keys,
            store,
            ours,
            uploads: Arc::new(Semaphore::new(UPLOADS)),
            links: Default::default(),
            contacts: Default::default(),
            moved: Notify::new(),
        });
        tokio::spawn(swarm.clone().accept());
        tokio::spawn(swarm.clone().stay_connected());
        tokio::spawn(swarm.clone().call_out(options.beacon_port));
        if let Some(key) = swarm.keys.directory.clone() {
            let http = http_client(&swarm.endpoint)?;
            tokio::spawn(swarm.clone().use_directory(key, http, options.directory));
        }
        Ok(swarm)
    }

    pub fn is_private(&self) -> bool {
        self.keys.is_private()
    }

    /// In unsafe mode.
    pub fn shares_everything(&self) -> bool {
        self.hello.everything
    }

    pub fn links(&self) -> Vec<Arc<Link>> {
        self.links.read().unwrap().clone()
    }

    // ---- picking a peer ----

    /// The peer that would be done first with the next `bytes` of this path.
    pub fn best(&self, store_hash: &str, bytes: u64, except: &[Arc<Link>]) -> Option<Arc<Link>> {
        let hash = short(store_hash);
        let links = self.links.read().unwrap();
        links
            .iter()
            .filter(|link| link.has(hash) && !link.is_benched() && self.may_carry(link))
            .filter(|link| !except.iter().any(|other| Arc::ptr_eq(link, other)))
            .min_by_key(|link| (link.is_avoided(), link.eta(bytes)))
            .cloned()
    }

    /// Relays are there to meet, not to move packages.
    pub fn may_carry(&self, link: &Link) -> bool {
        self.allow_relay || link.route().is_some_and(|(addr, _)| addr.is_ip())
    }

    // ---- connections ----

    async fn accept(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            if !self.keys.is_private() && !from_our_lan(&incoming) {
                incoming.refuse();
                continue;
            }
            let swarm = self.clone();
            tokio::spawn(async move {
                match timeout(DIAL_TIMEOUT, incoming).await {
                    Ok(Ok(conn)) => swarm.run_link(conn).await,
                    Ok(Err(e)) => debug!("incoming connection failed: {e:#}"),
                    Err(_) => debug!("incoming connection timed out"),
                }
            });
        }
    }

    async fn dial(self: Arc<Self>, addr: EndpointAddr) {
        let id = addr.id.fmt_short();
        match timeout(DIAL_TIMEOUT, self.endpoint.connect(addr, ALPN)).await {
            Ok(Ok(conn)) => self.run_link(conn).await,
            Ok(Err(e)) => debug!("can't connect to {id}: {e:#}"),
            Err(_) => debug!("can't connect to {id}: timed out"),
        }
    }

    /// Looks after one connection from the proof to the end.
    async fn run_link(self: Arc<Self>, conn: Connection) {
        let id = conn.remote_id();
        let theirs = match timeout(DIAL_TIMEOUT, prove(&conn, &self.keys.proof, self.hello)).await {
            Ok(Ok(hello)) => hello,
            other => {
                let why = other.map_or_else(|_| anyhow!("timed out"), |r| r.unwrap_err());
                info!("{} is not in our swarm: {why:#}", id.fmt_short());
                conn.close(1u8.into(), b"not in the same swarm");
                return;
            }
        };
        let link = Link::new(conn, self.hello, theirs);
        {
            let mut links = self.links.write().unwrap();
            // both sides may have dialed at the same time. then both keep the one that the smaller
            // id dialed. unless the peer was restarted: the old one is dead, we just don't know yet
            let first = |link: &Link| (link.conn.side() == Side::Client) == (self.endpoint.id() < id);
            let old = links.iter().position(|old| old.id() == id);
            let unwanted = match old {
                Some(i) => links[i].run == link.run && first(&links[i]) && !first(&link),
                None => links.len() >= MAX_LINKS,
            };
            if unwanted {
                link.conn.close(2u8.into(), b"one too many");
                return;
            }
            match old {
                Some(i) => std::mem::replace(&mut links[i], link.clone()).conn.close(2u8.into(), b"one too many"),
                None => {
                    info!("connected to {}", id.fmt_short());
                    links.push(link.clone());
                }
            }
        }

        let end = tokio::select! {
            end = link.announce(self.ours.clone()) => end,
            end = link.listen() => end,
            end = link.serve(self.store.clone(), self.uploads.clone()) => end,
            end = link.conn.closed() => Err(end.into()),
        };
        link.conn.close(0u8.into(), b"");
        {
            let mut links = self.links.write().unwrap();
            links.retain(|other| !Arc::ptr_eq(other, &link));
            if links.iter().any(|other| other.id() == id) {
                return; // replaced by another connection
            }
        }
        info!("lost {}: {:#}", id.fmt_short(), end.err().unwrap_or_else(|| anyhow!("done")));

        if let Some(contact) = self.contacts.lock().unwrap().get_mut(&id) {
            contact.dial_at = Instant::now() + self.head_start(id);
            contact.pause = FIRST_PAUSE;
        }
    }

    /// If both sides dialed at once there would be two connections. So the smaller id goes first,
    /// and the other one only steps in if that did not work.
    fn head_start(&self, other: EndpointId) -> Duration {
        Duration::from_secs(if self.endpoint.id() < other { 0 } else { 3 })
    }

    /// We heard of a member. `news`: it was just started or changed networks, so dial right away.
    pub fn meet(&self, id: EndpointId, addr: Option<SocketAddr>, news: bool) {
        if id == self.endpoint.id() {
            return;
        }
        let now = Instant::now();
        let mut contacts = self.contacts.lock().unwrap();
        let known = contacts.contains_key(&id);
        let contact = contacts.entry(id).or_insert_with(|| Contact {
            addr: EndpointAddr::new(id),
            heard: now,
            dial_at: now,
            pause: FIRST_PAUSE,
        });
        contact.heard = now;
        if news || !known {
            contact.dial_at = now + self.head_start(id);
            contact.pause = FIRST_PAUSE;
        }
        if let Some(addr) = addr.map(TransportAddr::Ip)
            && !contact.addr.addrs.contains(&addr)
        {
            if contact.addr.addrs.len() >= 4 {
                contact.addr.addrs.clear(); // it moved around, old addresses are no use
            }
            contact.addr.addrs.insert(addr);
        }
    }

    /// Another network, or one at last: what did not work a moment ago may work now.
    fn moved(&self) {
        let now = Instant::now();
        for (id, contact) in self.contacts.lock().unwrap().iter_mut() {
            contact.dial_at = now + self.head_start(*id);
            contact.pause = FIRST_PAUSE;
        }
        self.moved.notify_one();
    }

    async fn stay_connected(self: Arc<Self>) {
        loop {
            sleep(Duration::from_millis(250)).await;
            let linked: Vec<_> = self.links.read().unwrap().iter().map(|link| link.id()).collect();
            let now = Instant::now();
            let mut contacts = self.contacts.lock().unwrap();
            contacts.retain(|_, contact| contact.heard.elapsed() < FORGET);
            for (id, contact) in contacts.iter_mut() {
                if contact.dial_at <= now && !linked.contains(id) {
                    contact.dial_at = now + contact.pause;
                    contact.pause = (contact.pause * 2).min(LAST_PAUSE);
                    tokio::spawn(self.clone().dial(contact.addr.clone()));
                }
            }
        }
    }

    // ---- finding members on the LAN ----

    /// Calls out our id on every network we are in: a few times at the start, when the networks
    /// change, and every 30 s. Listens to the others at the same time.
    ///
    /// Not mDNS, because the usual library only talks on the interface of the default route. That
    /// finds nobody on a laptop with a VPN, or on a machine with two networks.
    async fn call_out(self: Arc<Self>, port: u16) {
        let socket = loop {
            match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await {
                Ok(socket) => break socket,
                Err(e) => warn!("can't look for machines on the LAN, UDP port {port}: {e}"),
            }
            sleep(Duration::from_secs(60)).await;
        };
        if let Err(e) = socket.set_broadcast(true) {
            warn!("can't look for machines on the LAN: {e}");
        }
        let mut networks = self.networks();
        let mut news = 3;
        let mut called = Instant::now();
        loop {
            let current = self.networks();
            if current != networks {
                networks = current;
                news = 3;
                self.moved();
            }
            if news > 0 || called.elapsed() > Duration::from_secs(30) {
                let packet = self.beacon(news > 0);
                for network in &networks {
                    if let Err(e) = socket.send_to(&packet, (*network, port)).await {
                        debug!("can't call out to {network}: {e}");
                    }
                }
                called = Instant::now();
                news -= news.min(1);
            }
            // listen until it is time to look at the networks again
            let _ = timeout(Duration::from_secs(if news > 0 { 1 } else { 5 }), async {
                let mut packet = [0; Self::BEACON_LEN + 1];
                loop {
                    let Ok((len, from)) = socket.recv_from(&mut packet).await else { continue };
                    let Some((id, addr, news)) = self.read_beacon(&packet[..len], from) else { continue };
                    self.meet(id, Some(addr), news);
                    if news && id != self.endpoint.id() {
                        // it does not know us yet
                        let _ = socket.send_to(&self.beacon(false), from).await;
                    }
                }
            })
            .await;
        }
    }

    /// The broadcast address of every network to look in. Computed, because many machines with a
    /// static address don't have one set (NixOS does not add it).
    fn networks(&self) -> Vec<Ipv4Addr> {
        let wanted = |addr: &Ifv4Addr| {
            // not on tunnels between two addresses, and without a phrase not among strangers
            addr.netmask.to_bits().leading_ones() <= 30
                && !addr.ip.is_loopback()
                && (self.keys.is_private() || is_private(addr.ip.into()))
        };
        let mut all: Vec<_> = get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|interface| match interface.addr {
                IfAddr::V4(addr) if wanted(&addr) => Some(addr.ip | !addr.netmask),
                _ => None,
            })
            .collect();
        all.sort();
        all.dedup();
        all
    }

    const BEACON_LEN: usize = 32 + 2 + 1 + 16;

    /// Our id, port, "I'm new here" and a tag only members can compute.
    pub fn beacon(&self, news: bool) -> Vec<u8> {
        let port = self.endpoint.bound_sockets().iter().find(|a| a.is_ipv4()).map_or(0, |a| a.port());
        let mut packet = self.endpoint.id().as_bytes().to_vec();
        packet.extend(port.to_be_bytes());
        packet.push(news.into());
        let tag = blake3::keyed_hash(&self.keys.beacon, &packet);
        packet.extend(&tag.as_bytes()[..16]);
        packet
    }

    pub fn read_beacon(&self, packet: &[u8], from: SocketAddr) -> Option<(EndpointId, SocketAddr, bool)> {
        let (body, tag) = packet.split_at_checked(Self::BEACON_LEN - 16)?;
        if tag != &blake3::keyed_hash(&self.keys.beacon, body).as_bytes()[..16] {
            return None; // another swarm
        }
        // everybody can compute the open swarm's tag, also somebody far away
        if !self.keys.is_private() && !on_our_lan(from.ip()) {
            return None;
        }
        let id = EndpointId::from_bytes(body[..32].try_into().ok()?).ok()?;
        let port = u16::from_be_bytes([body[32], body[33]]);
        Some((id, SocketAddr::new(from.ip(), port), body[34] == 1))
    }

    // ---- finding members across the internet ----

    async fn use_directory(self: Arc<Self>, key: SecretKey, http: reqwest::Client, server: reqwest::Url) {
        let url = format!("{}/{}", server.as_str().trim_end_matches('/'), key.public().to_z32());
        const SOON: f64 = 5.0;
        const LATER: f64 = 240.0;
        let mut retry = SOON;
        loop {
            let wait = match self.visit_directory(&key, &http, &url).await {
                Ok(changed) => {
                    retry = SOON;
                    // somebody else may have written at the same moment. look again soon
                    if changed { SOON } else { LATER }
                }
                Err(e) => {
                    debug!("internet directory: {e:#}");
                    let wait = retry;
                    retry = LATER.min(retry * 2.0);
                    wait
                }
            };
            sleep(Duration::from_secs_f64(SOON * rand::random_range(0.7..1.3))).await;
            tokio::select! {
                _ = sleep(Duration::from_secs_f64((wait - SOON) * rand::random_range(0.7..1.3))) => {}
                // the internet may take a moment longer than our own network
                _ = self.moved.notified() => retry = SOON,
            }
        }
    }

    /// Dials the members in the record and makes sure we are in there too. True if we changed it.
    async fn visit_directory(&self, key: &SecretKey, http: &reqwest::Client, url: &str) -> Result<bool> {
        let us = self.endpoint.id();
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        let answer = http.get(url).send().await?;
        let mut members: Vec<(EndpointId, u64)> = if answer.status() == reqwest::StatusCode::NOT_FOUND {
            vec![]
        } else {
            let packet = answer.error_for_status()?.bytes().await?;
            let packet = SignedPacket::from_relay_payload(&key.public(), &packet).map_err(|e| anyhow!("{e:#}"))?;
            packet.txt_records(ENTRY).iter().filter_map(|text| parse_member(text)).collect()
        };
        members.retain(|(_, seen)| now.abs_diff(*seen) < 2 * 3600);
        for (id, _) in &members {
            self.meet(*id, None, false);
        }
        if members.iter().any(|(id, seen)| *id == us && now.abs_diff(*seen) < 1800) {
            return Ok(false);
        }
        members.retain(|(id, _)| *id != us);
        members.push((us, now));
        members.sort_by_key(|(_, seen)| std::cmp::Reverse(*seen));
        members.truncate(MAX_MEMBERS);
        let entries = members.iter().map(|(id, seen)| format!("{} {seen}", id.to_z32()));
        let packet = SignedPacket::from_txt_strings(key, ENTRY, entries, 300).map_err(|e| anyhow!("{e:#}"))?;
        http.put(url).body(packet.to_relay_payload()).send().await?.error_for_status()?;
        Ok(true)
    }
}

const ENTRY: &str = "_irohix";
/// More do not fit into one record (1000 bytes). Members beyond that still find the ones in it.
const MAX_MEMBERS: usize = 12;

fn parse_member(text: &str) -> Option<(EndpointId, u64)> {
    let (id, seen) = text.split_once(' ')?;
    Some((EndpointId::from_z32(id).ok()?, seen.parse().ok()?))
}

/// For plain HTTPS, trusting the same certificates as the endpoint.
pub fn http_client(endpoint: &Endpoint) -> Result<reqwest::Client> {
    let mut tls = endpoint.tls_config().clone();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(10))
        // the defaults are too small to use a fast line, or many downloads at once
        .http2_initial_stream_window_size(10 << 20)
        .http2_initial_connection_window_size(64 << 20)
        .user_agent(concat!("irohix/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("HTTP client")
}

fn from_our_lan(incoming: &Incoming) -> bool {
    matches!(incoming.remote_addr(), IncomingAddr::Ip(addr) if on_our_lan(addr.ip()))
}

/// Without a phrase everybody may join, so "everybody" has to end at the router: only private
/// addresses, and only in a network we are directly attached to.
fn on_our_lan(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let same_network = |ours: &IfAddr| match (ours, ip) {
        (IfAddr::V4(our), IpAddr::V4(ip)) => our.ip & our.netmask == ip & our.netmask,
        (IfAddr::V6(our), IpAddr::V6(ip)) => our.ip & our.netmask == ip & our.netmask,
        _ => false,
    };
    ip.is_loopback()
        || is_private(ip) && get_if_addrs().is_ok_and(|all| all.iter().any(|interface| same_network(&interface.addr)))
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_lead_to_different_keys() {
        let keys = |phrase| Keys::new(phrase, false).unwrap();
        let (a, b, open) = (keys(Some("purple tractors")), keys(Some("purple tractor!")), keys(None));
        assert!(a.proof != b.proof && a.beacon != b.beacon && a.proof != open.proof);
        assert!(a.directory.unwrap().public() != b.directory.unwrap().public() && open.directory.is_none());
        assert!(Keys::new(Some("tractors"), false).is_err(), "too short");
    }

    #[test]
    fn unsafe_mode_wants_a_good_phrase() {
        assert!(Keys::new(None, true).is_err(), "anybody could join");
        assert!(Keys::new(Some("purple tractors"), true).is_err(), "too short for that");
        let key = |phrase| Keys::new(Some(phrase), true).unwrap().signer.unwrap().public().to_string();
        let ours = key("purple tractors sing at midnight");
        assert!(ours.starts_with("irohix-swarm-1:") && ours != key("purple tractors sing at noon"));
        assert_eq!(ours, key("purple tractors sing at midnight"), "all members have the same key");
        assert!(Keys::new(Some("purple tractors sing at midnight"), false).unwrap().signer.is_none());
    }

    #[test]
    fn our_lan_ends_at_the_router() {
        assert!(on_our_lan([127, 0, 0, 1].into()));
        assert!(!on_our_lan([1, 1, 1, 1].into()), "public");
        assert!(!on_our_lan([192, 0, 2, 77].into()), "public");
        assert!(!on_our_lan([10, 254, 253, 252].into()), "private, but not a network we are in");
        assert!(!on_our_lan("2606:4700::1111".parse().unwrap()), "public");
    }
}
