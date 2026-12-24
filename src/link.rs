//! One connection to one peer. The whole wire format is in this file.
//!
//! | stream                    | sent                                | answer                        |
//! |---------------------------|-------------------------------------|-------------------------------|
//! | first one, by the dialer  | run number, mode, proof             | run number, mode, proof       |
//! | one each way, stays open  | counts, short hashes added, removed | -                             |
//! | one per question          | `r`, store hash                     | 1, signed record              |
//! | one per question          | `d`, store hash, NAR hash, offset   | 1, NAR from that offset, zstd |
//!
//! Numbers are big endian. The answer to a question about a path we can't offer is a single 0.
//! Mode is 1 in unsafe mode. Paths the main cache did not sign only exist if both sides say so.

use std::{
    collections::HashSet,
    fmt::{self, Display},
    io::{self, Write},
    path::Path,
    pin::pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use iroh::{
    EndpointId, TransportAddr,
    endpoint::{Connection, RecvStream, SendStream, Side},
};
use tokio::{
    io::{AsyncReadExt, BufReader},
    sync::{Semaphore, mpsc, watch},
    task::spawn_blocking,
    time::timeout,
};
use tracing::debug;

use crate::{
    nar,
    narinfo::NarInfo,
    nix32,
    store::{Holdings, Stock, Store},
    unpack::Unpacker,
};

pub const ALPN: &[u8] = b"irohix/2";

const RECORD: u8 = b'r';
const DATA: u8 = b'd';

/// A peer that sends nothing at all for this long is as good as gone. With a long ping it gets more
/// time, but not more than the second number.
const SILENCE: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(20));
const MINUTE: Duration = Duration::from_secs(60);
/// More paths than any real store has. Keeps a hostile peer from filling our memory.
const MAX_HOLDINGS: usize = 2_000_000;
const MAX_RECORD: usize = 1 << 20;
/// zstd window: 8 MiB. Level 3 needs 2, a hostile peer could ask for gigabytes.
const MAX_WINDOW_LOG: u32 = 23;
const LEVEL: i32 = 3;
/// How long an old speed measurement counts.
pub const REMEMBER_SPEED: Duration = Duration::from_secs(600);

/// How long a NAR takes at this many bytes per second. Packages shrink to about 30% when packed.
pub fn transfer_time(nar_size: u64, speed: f64) -> Duration {
    Duration::from_secs_f64((nar_size as f64 * 0.3 / speed.max(1.0)).min(1e6))
}

/// What both sides say about themselves before anything else.
#[derive(Clone, Copy, Debug)]
pub struct Hello {
    /// A random number, new on every start.
    pub run: [u8; 8],
    /// In unsafe mode.
    pub everything: bool,
}

/// Both sides show that they know the swarm's key. The proof covers a secret of this one encrypted
/// session, so it is worthless on any other connection. Returns what the other side said.
pub async fn prove(conn: &Connection, key: &[u8; 32], ours: Hello) -> Result<Hello> {
    let mut session = [0; 32];
    conn.export_keying_material(&mut session, b"irohix proof", b"").map_err(|e| anyhow!("{e:?}"))?;
    let proof = |who: &[u8], hello: &[u8]| {
        *blake3::Hasher::new_keyed(key).update(who).update(hello).update(&session).finalize().as_bytes()
    };
    let tell = async |send: &mut SendStream, who: &[u8]| -> Result<()> {
        let hello = [&ours.run[..], &[ours.everything.into()]].concat();
        send.write_all(&[&hello[..], &proof(who, &hello)].concat()).await?;
        Ok(())
    };
    let hear = async |recv: &mut RecvStream, who: &[u8]| -> Result<Hello> {
        let (mut hello, mut theirs) = ([0; 9], [0; 32]);
        recv.read_exact(&mut hello).await?;
        recv.read_exact(&mut theirs).await?;
        // comparing blake3 hashes takes the same time wherever they differ
        ensure!(blake3::Hash::from(proof(who, &hello)) == theirs, "wrong proof");
        let [run @ .., mode] = hello;
        Ok(Hello { run, everything: mode == 1 })
    };
    if conn.side() == Side::Client {
        let (mut send, mut recv) = conn.open_bi().await?;
        tell(&mut send, b"dialer").await?;
        hear(&mut recv, b"acceptor").await
    } else {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let theirs = hear(&mut recv, b"dialer").await?;
        tell(&mut send, b"acceptor").await?;
        Ok(theirs)
    }
}

/// A peer did not deliver in time. It may do so again any moment.
#[derive(Debug)]
pub struct Stalled;

impl Display for Stalled {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "stalled")
    }
}

impl std::error::Error for Stalled {}

pub struct Link {
    pub conn: Connection,
    /// Changes when the peer restarts.
    pub run: [u8; 8],
    /// Both sides are in unsafe mode.
    pub everything: bool,
    has: RwLock<Holdings>,
    meter: Mutex<Meter>,
    benched_until: Mutex<Option<Instant>>,
    avoided_until: Mutex<Option<Instant>>,
    /// Bytes (unpacked) we asked this peer for and did not get yet.
    queued: AtomicU64,
    pub received: AtomicU64,
    pub sent: AtomicU64,
}

impl Link {
    pub fn new(conn: Connection, ours: Hello, theirs: Hello) -> Arc<Self> {
        Arc::new(Self {
            conn,
            run: theirs.run,
            everything: ours.everything && theirs.everything,
            has: Default::default(),
            meter: Mutex::new(Meter::new()),
            benched_until: Default::default(),
            avoided_until: Default::default(),
            queued: Default::default(),
            received: Default::default(),
            sent: Default::default(),
        })
    }

    pub fn id(&self) -> EndpointId {
        self.conn.remote_id()
    }

    // ---- which peer is best ----

    pub fn has(&self, short_hash: u64) -> bool {
        self.has.read().unwrap().contains(&short_hash)
    }

    pub fn holdings(&self) -> usize {
        self.has.read().unwrap().len()
    }

    /// The network path in use and its ping.
    pub fn route(&self) -> Option<(TransportAddr, Duration)> {
        let paths = self.conn.paths();
        let path = paths.iter().find(|path| path.is_selected())?;
        Some((path.remote_addr().clone(), path.rtt()))
    }

    /// Bytes per second. Measured, or guessed from the ping as long as nothing was measured.
    pub fn speed(&self) -> f64 {
        self.measured_speed().unwrap_or_else(|| {
            let ping = self.route().map_or(1.0, |(_, ping)| ping.as_secs_f64());
            64.0 * 1024.0 / ping.max(0.0005)
        })
    }

    pub fn measured_speed(&self) -> Option<f64> {
        self.meter.lock().unwrap().speed.filter(|(_, at)| at.elapsed() < REMEMBER_SPEED).map(|(speed, _)| speed)
    }

    /// When would `bytes` more be here, counting what is already in the queue?
    pub fn eta(&self, bytes: u64) -> Duration {
        let ping = self.route().map_or(Duration::from_secs(1), |(_, ping)| ping);
        ping + transfer_time(self.queued.load(Relaxed) + bytes, self.speed())
    }

    /// Don't ask this peer for a while.
    pub fn bench(&self, time: Duration) {
        *self.benched_until.lock().unwrap() = Some(Instant::now() + time);
    }

    pub fn is_benched(&self) -> bool {
        self.benched_until.lock().unwrap().is_some_and(|until| until > Instant::now())
    }

    /// Only ask this peer for what nobody else has, for a while.
    pub fn avoid(&self, time: Duration) {
        *self.avoided_until.lock().unwrap() = Some(Instant::now() + time);
    }

    pub fn is_avoided(&self) -> bool {
        self.avoided_until.lock().unwrap().is_some_and(|until| until > Instant::now())
    }

    /// Waits for the next part of an answer, `next`. All questions below need this.
    ///
    /// On a slow line everything stands in one long queue: one answer can take a minute while others
    /// come in. So the peer is only in trouble if nothing comes at all. And if there is no `choice`,
    /// because nobody else could give this answer, it gets more time.
    pub async fn wait<T>(&self, next: impl Future<Output = Result<T>>, choice: impl Fn() -> bool) -> Result<T> {
        let start = Instant::now();
        let mut next = pin!(next);
        loop {
            if let Ok(next) = timeout(Duration::from_secs(1), &mut next).await {
                return next;
            }
            let ping = self.route().map_or(Duration::ZERO, |(_, ping)| ping);
            let silence = self.meter.lock().unwrap().heard.max(start).elapsed();
            ensure!(silence < MINUTE, "no answer");
            let stalled = silence > (ping * 4).clamp(SILENCE.0, SILENCE.1) && choice();
            // nix does not wait longer than 5 minutes either
            ensure!(!stalled && start.elapsed() < 5 * MINUTE, Stalled);
        }
    }

    // ---- telling each other what we have ----

    /// Sends our list, then every change to it.
    pub async fn announce(&self, mut ours: watch::Receiver<Stock>) -> Result<()> {
        let mut stream = self.conn.open_uni().await?;
        let mut told = Arc::new(HashSet::new());
        loop {
            let stock = ours.borrow_and_update().clone();
            let now = if self.everything { stock.everything } else { stock.official };
            let added: Vec<_> = now.difference(&told).collect();
            let removed: Vec<_> = told.difference(&now).collect();
            if !added.is_empty() || !removed.is_empty() {
                let mut frame = Vec::with_capacity(8 + 8 * (added.len() + removed.len()));
                frame.extend((added.len() as u32).to_be_bytes());
                frame.extend((removed.len() as u32).to_be_bytes());
                frame.extend(added.into_iter().chain(removed).flat_map(|hash| hash.to_be_bytes()));
                stream.write_all(&frame).await?;
            }
            told = now;
            ours.changed().await?;
        }
    }

    /// Keeps up with the peer's list.
    pub async fn listen(&self) -> Result<()> {
        let mut stream = BufReader::with_capacity(64 * 1024, self.conn.accept_uni().await?);
        loop {
            let added = stream.read_u32().await? as usize;
            let removed = stream.read_u32().await? as usize;
            ensure!(self.holdings() + added <= MAX_HOLDINGS && removed <= MAX_HOLDINGS, "absurdly long list");
            let mut hashes = Vec::new();
            for _ in 0..added + removed {
                hashes.push(stream.read_u64().await?);
            }
            let mut has = self.has.write().unwrap();
            has.extend(&hashes[..added]);
            for hash in &hashes[added..] {
                has.remove(hash);
            }
        }
    }

    // ---- answering ----

    pub async fn serve(self: &Arc<Self>, store: Arc<Store>, uploads: Arc<Semaphore>) -> Result<()> {
        loop {
            let (send, recv) = self.conn.accept_bi().await?;
            let (link, store, uploads) = (self.clone(), store.clone(), uploads.clone());
            tokio::spawn(async move {
                if let Err(e) = link.answer(store, uploads, send, recv).await {
                    debug!("question from {} not answered: {e:#}", link.id().fmt_short());
                }
            });
        }
    }

    async fn answer(
        &self,
        store: Arc<Store>,
        uploads: Arc<Semaphore>,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<()> {
        let kind = recv.read_u8().await?;
        let mut hash = [0; 32];
        recv.read_exact(&mut hash).await?;
        let hash = str::from_utf8(&hash)?.to_owned();
        ensure!(nix32::is_store_hash(&hash), "not a store hash");
        let (mut nar_hash, mut skip) = ([0; 32], 0);
        if kind == DATA {
            recv.read_exact(&mut nar_hash).await?;
            skip = recv.read_u64().await?;
        }

        // too busy counts as "don't have it": the peer asks somebody else
        let slot = (kind == DATA).then(|| uploads.try_acquire_owned()).transpose();
        let everything = self.everything;
        let info = spawn_blocking(move || store.lookup(&hash, everything)).await??;
        // so does a path of the same name with other content. two builds of it can differ
        let info = info.filter(|info| kind != DATA || info.nar_hash == nar_hash);
        let (Ok(_slot), Some(info)) = (slot, info) else {
            send.write_all(&[0]).await?;
            return Ok(());
        };
        match kind {
            RECORD => {
                send.write_all(&[1]).await?;
                send.write_all(info.render().as_bytes()).await?;
            }
            DATA => {
                send.write_all(&[1]).await?;
                let (pieces, mut rx) = mpsc::channel(4);
                let writer = spawn_blocking(move || -> io::Result<()> {
                    let out = io::BufWriter::with_capacity(128 * 1024, Pieces(pieces));
                    let mut zstd = zstd::Encoder::new(out, LEVEL)?;
                    nar::write(Path::new(&info.path), skip, &mut zstd)?;
                    zstd.finish()?.flush()
                });
                while let Some(piece) = rx.recv().await {
                    self.sent.fetch_add(piece.len() as u64, Relaxed);
                    send.write_chunk(piece).await?;
                }
                writer.await?.context("reading the path")?;
            }
            _ => bail!("unknown question"),
        }
        Ok(())
    }

    // ---- asking ----

    /// `None` if the peer does not have it (any more), or is too busy.
    async fn ask(&self, question: &[&[u8]]) -> Result<Option<RecvStream>> {
        let (mut send, mut recv) = self.conn.open_bi().await?;
        send.write_all(&question.concat()).await?;
        send.finish()?;
        Ok((recv.read_u8().await? == 1).then_some(recv))
    }

    pub async fn record(&self, store_hash: &str) -> Result<Option<NarInfo>> {
        let Some(mut recv) = self.ask(&[&[RECORD], store_hash.as_bytes()]).await? else { return Ok(None) };
        let text = recv.read_to_end(MAX_RECORD).await?;
        Ok(Some(NarInfo::parse(str::from_utf8(&text)?)?))
    }

    /// Starts getting a NAR of `size` bytes, from byte `offset` on.
    pub async fn download(
        self: &Arc<Self>,
        store_hash: &str,
        nar_hash: &[u8; 32],
        offset: u64,
        size: u64,
    ) -> Result<Option<Download>> {
        let queued = Queued::new(self.clone(), size - offset);
        let unpacker = Unpacker::zstd(MAX_WINDOW_LOG)?;
        let recv = self.ask(&[&[DATA], store_hash.as_bytes(), nar_hash, &offset.to_be_bytes()]).await?;
        Ok(recv.map(|recv| Download { queued, recv, unpacker }))
    }
}

/// The part of a peer's queue that belongs to one download.
struct Queued {
    link: Arc<Link>,
    left: u64,
}

impl Queued {
    fn new(link: Arc<Link>, left: u64) -> Self {
        link.queued.fetch_add(left, Relaxed);
        Self { link, left }
    }

    fn arrived(&mut self, bytes: u64) {
        let bytes = bytes.min(self.left);
        self.left -= bytes;
        self.link.queued.fetch_sub(bytes, Relaxed);
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.arrived(self.left);
    }
}

/// Hands what the blocking NAR writer produces to the async side.
struct Pieces(mpsc::Sender<Bytes>);

impl Write for Pieces {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.blocking_send(Bytes::copy_from_slice(buf)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A NAR on its way to us.
pub struct Download {
    queued: Queued,
    recv: RecvStream,
    unpacker: Unpacker,
}

impl Download {
    /// The next piece, unpacked but unchecked. `None` when the peer is done sending.
    pub async fn next(&mut self) -> Result<Option<Bytes>> {
        let link = self.queued.link.clone();
        loop {
            if let Some(piece) = self.unpacker.next()? {
                self.queued.arrived(piece.len() as u64);
                return Ok(Some(piece));
            }
            let waiting = Waiting::start(&link.meter);
            let chunk = self.recv.read_chunk(256 * 1024).await?;
            let Some(chunk) = chunk else { return Ok(None) };
            waiting.end(chunk.len() as u64);
            link.received.fetch_add(chunk.len() as u64, Relaxed);
            self.unpacker.feed(chunk);
        }
    }
}

/// How fast a peer delivers. Only counts the time in which we were really waiting for it, so a
/// slow disk or a slow nix on our side does not make the peer look bad.
struct Meter {
    /// Bytes per second as they come over the network, smoothed, and when that was measured.
    speed: Option<(f64, Instant)>,
    /// When the last bytes came.
    heard: Instant,
    /// Transfers waiting for bytes right now, and since when at least one is.
    waiting: u32,
    since: Instant,
    /// Waiting time and bytes that are not part of `speed` yet.
    waited: Duration,
    bytes: u64,
}

impl Meter {
    const SAMPLE: Duration = Duration::from_millis(200);

    fn new() -> Self {
        let now = Instant::now();
        Self { speed: None, heard: now, waiting: 0, since: now, waited: Duration::ZERO, bytes: 0 }
    }
}

struct Waiting<'a>(&'a Mutex<Meter>);

impl<'a> Waiting<'a> {
    fn start(meter: &'a Mutex<Meter>) -> Self {
        let mut m = meter.lock().unwrap();
        if m.waiting == 0 {
            m.since = Instant::now();
        }
        m.waiting += 1;
        Self(meter)
    }

    fn end(self, bytes: u64) {
        let mut m = self.0.lock().unwrap();
        m.bytes += bytes;
        m.heard = Instant::now();
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap();
        let now = Instant::now();
        let waited = now - m.since;
        m.waited += waited;
        m.since = now;
        m.waiting -= 1;
        if m.waited >= Meter::SAMPLE {
            let sample = m.bytes as f64 / m.waited.as_secs_f64();
            let speed = m.speed.map_or(sample, |(speed, _)| speed * 0.7 + sample * 0.3);
            m.speed = Some((speed, now));
            m.waited = Duration::ZERO;
            m.bytes = 0;
        }
    }
}
