//! What nix can ask us for: the record of a path, and its content.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::{
    cache::{self, MainCache},
    link::{self, Link, transfer_time},
    narinfo::{NarInfo, Signed},
    swarm::Swarm,
};

/// Transfers that take longer are worth a look at how fast the main cache would be.
const WORTH_A_LOOK: Duration = Duration::from_millis(500);
/// Until the first byte from the main cache is here.
const MAIN_CACHE_DELAY: Duration = Duration::from_millis(100);

pub struct Node {
    pub swarm: Arc<Swarm>,
    pub cache: Arc<MainCache>,
    /// Records we handed to nix. It asks for the content next.
    records: Mutex<HashMap<String, Signed>>,
}

impl Node {
    pub fn new(swarm: Arc<Swarm>, cache: MainCache) -> Self {
        Self { swarm, cache: Arc::new(cache), records: Default::default() }
    }

    /// The signed record of a path that a peer has. `None` sends nix to the main cache.
    pub async fn offer(&self, store_hash: &str) -> Option<Signed> {
        // nobody has it: say so at once, without asking anybody
        self.swarm.best(store_hash, 0, &[])?;
        self.record(store_hash).await
    }

    /// The signed record of any path.
    pub async fn record(&self, store_hash: &str) -> Option<Signed> {
        let known = self.records.lock().unwrap().get(store_hash).cloned();
        if known.is_some() {
            return known;
        }
        let info = match self.cache.record(store_hash).await {
            Ok(Some(info)) => info,
            // not reachable, or gone from there: a peer's copy carries the same signature
            Ok(None) | Err(_) => self.record_from_peer(store_hash).await?,
        };
        let mut records = self.records.lock().unwrap();
        if records.len() > 50_000 {
            records.clear();
        }
        records.insert(store_hash.into(), info.clone());
        Some(info)
    }

    async fn record_from_peer(&self, store_hash: &str) -> Option<Signed> {
        let mut asked = vec![];
        while let Some(link) = self.swarm.best(store_hash, 0, &asked) {
            let answer = link.record(store_hash).await.and_then(|info| {
                // the signature does not cover these two
                let info = info.map(|info| NarInfo { file: None, deriver: None, ..info });
                info.map(|info| info.check(store_hash, &self.cache.key)).transpose()
            });
            match answer {
                Ok(Some(info)) => return Some(info),
                Ok(None) => {}
                Err(e) => debug!("record from {}: {e:#}", link.id().fmt_short()),
            }
            asked.push(link);
        }
        None
    }

    /// Streams the content of a path into `out`, from whoever is done with it first. That can also
    /// be the main cache, and it can change on the way without nix noticing.
    ///
    /// The last piece is held back until the hash of everything is right. So nix never gets a
    /// complete download of wrong content from us, and it checks the hash again itself.
    pub async fn download(&self, info: &Signed, out: mpsc::Sender<Bytes>) -> Result<()> {
        let started = Instant::now();
        let mut job = Job {
            info,
            out,
            left: info.nar_size,
            sum: Sha256::new(),
            sources: vec![],
            failed: vec![],
            main_cache_failed: false,
            switches: 0,
        };
        loop {
            let source = match self.swarm.best(info.store_hash(), job.left, &job.failed) {
                Some(link) if !self.main_cache_is_faster(&job, &link, link.eta(job.left)) => Source::Peer(link),
                None if job.main_cache_failed => bail!("nobody left who can deliver it"),
                _ => Source::MainCache,
            };
            debug!("{}: {:.1} MB left, asking {}", info.name(), job.left as f64 / 1e6, source.name());
            match (self.pull(&source, &mut job).await, source) {
                (Ok(Outcome::Done), _) => break,
                (Ok(Outcome::LookAgain), _) => job.switches += 1,
                (Ok(Outcome::Refused), Source::Peer(link)) => job.failed.push(link),
                (Err(Trouble::WithSource(e)), Source::Peer(link)) => {
                    info!("{} from {}: {e:#}", info.name(), link.id().fmt_short());
                    link.bench(Duration::from_secs(60));
                    job.failed.push(link);
                }
                (Err(Trouble::WithSource(e)), Source::MainCache) => {
                    debug!("{} from the main cache: {e:#}", info.name());
                    job.main_cache_failed = true;
                }
                (Ok(Outcome::Refused), Source::MainCache) => job.main_cache_failed = true,
                (Err(Trouble::WithEverything(e)), _) => return Err(e),
            }
        }
        info!(
            "got {} ({:.1} MB in {:.2} s) from {}",
            info.name(),
            info.nar_size as f64 / 1e6,
            started.elapsed().as_secs_f64(),
            job.sources.iter().map(Source::name).collect::<Vec<_>>().join(", ")
        );
        Ok(())
    }

    /// Would the main cache be done sooner? `time` is what the peer still needs. The main cache has
    /// to start at zero. Only says yes if both speeds were really measured.
    fn main_cache_is_faster(&self, job: &Job, link: &Link, time: Duration) -> bool {
        if job.main_cache_failed {
            return false;
        }
        if time > WORTH_A_LOOK && self.cache.wants_measuring() {
            // with the biggest package nix asked for lately. a small one is over too soon
            let biggest = self.records.lock().unwrap().values().max_by_key(|info| info.nar_size).cloned();
            tokio::spawn(self.cache.clone().measure(biggest.unwrap_or(job.info.clone())));
        }
        let (Some(peer), Some(main)) = (link.measured_speed(), self.cache.speed()) else { return false };
        main > 1.5 * peer && time > MAIN_CACHE_DELAY + transfer_time(job.info.nar_size, main)
    }

    /// Takes as much as possible from one source.
    async fn pull(&self, source: &Source, job: &mut Job<'_>) -> Result<Outcome, Trouble> {
        use Trouble::{WithEverything, WithSource};
        let (info, hash, size) = (job.info, job.info.store_hash(), job.info.nar_size);
        let offset = size - job.left;
        let mut stream = match source {
            Source::Peer(link) => match link.download(hash, offset, size).await.map_err(WithSource)? {
                Some(download) => Stream::Peer(download),
                None => return Ok(Outcome::Refused),
            },
            Source::MainCache => Stream::MainCache(self.cache.download(info, offset).await.map_err(WithSource)?),
        };
        if !job.sources.iter().any(|known| known.name() == source.name()) {
            job.sources.push(source.clone());
        }
        let mut looked = Instant::now();
        loop {
            let piece = match &mut stream {
                Stream::Peer(download) => download.next().await,
                Stream::MainCache(download) => download.next().await,
            };
            let piece = piece.and_then(|piece| piece.context("stopped in the middle")).map_err(WithSource)?;
            job.sum.update(&piece);
            let too_long = piece.len() as u64 > job.left;
            job.left = job.left.saturating_sub(piece.len() as u64);
            if job.left == 0 {
                if too_long || job.sum.finalize_reset()[..] != job.info.nar_hash {
                    // with more than one source we can't tell who it was
                    for source in &job.sources {
                        warn!("{} sent wrong content for {}", source.name(), job.info.name());
                        if let Source::Peer(link) = source {
                            link.bench(Duration::from_secs(600));
                        }
                    }
                    return Err(WithEverything(anyhow!("content does not match the signed hash")));
                }
                let _ = job.out.send(piece).await;
                return Ok(Outcome::Done);
            }
            if job.out.send(piece).await.is_err() {
                return Err(WithEverything(anyhow!("nix hung up")));
            }

            if let Source::Peer(link) = source
                && looked.elapsed() > Duration::from_millis(500)
                && job.switches < 3
            {
                looked = Instant::now();
                let others = [&job.failed[..], std::slice::from_ref(link)].concat();
                let other = self.swarm.best(hash, job.left, &others);
                if other.is_some_and(|other| other.eta(job.left) * 2 < link.eta(0))
                    || self.main_cache_is_faster(job, link, link.eta(0))
                {
                    return Ok(Outcome::LookAgain);
                }
            }
        }
    }
}

/// One package on its way to nix.
struct Job<'a> {
    info: &'a Signed,
    out: mpsc::Sender<Bytes>,
    /// Bytes nix did not get yet, and the hash of those it got.
    left: u64,
    sum: Sha256,
    /// Everybody who delivered a part.
    sources: Vec<Source>,
    failed: Vec<Arc<Link>>,
    main_cache_failed: bool,
    switches: u32,
}

#[derive(Clone)]
enum Source {
    Peer(Arc<Link>),
    MainCache,
}

impl Source {
    fn name(&self) -> String {
        match self {
            Self::Peer(link) => link.id().fmt_short().to_string(),
            Self::MainCache => "the main cache".into(),
        }
    }
}

enum Stream {
    Peer(link::Download),
    MainCache(cache::Download),
}

enum Outcome {
    Done,
    /// Somebody else would be done much sooner.
    LookAgain,
    /// The peer does not have it any more, or is busy.
    Refused,
}

enum Trouble {
    WithSource(anyhow::Error),
    WithEverything(anyhow::Error),
}
