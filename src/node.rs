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
    link::{self, Link, Stalled, transfer_time},
    narinfo::{NarInfo, Signed, Trust},
    swarm::Swarm,
};

/// Transfers that take longer are worth a look at how fast the main cache would be.
const WORTH_A_LOOK: Duration = Duration::from_millis(500);
/// Until the first byte from the main cache is here.
const MAIN_CACHE_DELAY: Duration = Duration::from_millis(100);

pub struct Node {
    pub swarm: Arc<Swarm>,
    pub cache: Arc<MainCache>,
    trust: Arc<Trust>,
    /// Records we handed to nix. It asks for the content next.
    records: Mutex<HashMap<String, Signed>>,
}

impl Node {
    pub fn new(swarm: Arc<Swarm>, cache: MainCache, trust: Arc<Trust>) -> Self {
        Self { swarm, cache: Arc::new(cache), trust, records: Default::default() }
    }

    /// The signed record of a path that a peer has. `None` sends nix to the main cache.
    pub async fn offer(&self, store_hash: &str) -> Option<Signed> {
        // nobody has it: say so at once, without asking anybody
        self.swarm.best(store_hash, 0, &[])?;
        self.record(store_hash, None).await
    }

    /// The signed record of any path. With `nar_hash` only the one of exactly this content: nix
    /// remembers records for weeks, and a path that is not official may change meanwhile.
    pub async fn record(&self, store_hash: &str, nar_hash: Option<[u8; 32]>) -> Option<Signed> {
        let known = self.records.lock().unwrap().get(store_hash).cloned();
        if let Some(info) = known
            && nar_hash.map_or(info.official, |hash| hash == info.nar_hash)
        {
            return Some(info);
        }
        let fits = |info: &Signed| nar_hash.is_none_or(|hash| hash == info.nar_hash);
        let info = match self.cache.record(store_hash).await {
            Ok(Some(info)) if fits(&info) => info,
            // not reachable, or it does not have that: a peer's copy carries a signature as well
            _ => self.record_from_peer(store_hash, fits).await?,
        };
        let mut records = self.records.lock().unwrap();
        if records.len() > 50_000 {
            records.clear();
        }
        records.insert(store_hash.into(), info.clone());
        Some(info)
    }

    async fn record_from_peer(&self, store_hash: &str, fits: impl Fn(&Signed) -> bool) -> Option<Signed> {
        let mut asked = vec![];
        while let Some(link) = self.swarm.best(store_hash, 0, &asked) {
            asked.push(link.clone());
            // what the main cache does not know can only come from friends in unsafe mode
            let another = || self.swarm.best(store_hash, 0, &asked).is_some_and(|next| !next.is_avoided());
            let answer = link.wait(link.record(store_hash), || !link.everything || another()).await;
            if let Err(e) = &answer {
                leave_alone(&link, e);
            }
            let answer = answer.and_then(|info| {
                // the signature does not cover these two
                let info = info.map(|info| NarInfo { file: None, deriver: None, ..info });
                info.map(|info| self.trust.check(info, store_hash, link.everything)).transpose()
            });
            match answer {
                Ok(Some(info)) if fits(&info) => return Some(info),
                Ok(_) => {}
                Err(e) => debug!("record from {}: {e:#}", link.id().fmt_short()),
            }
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
            no_main_cache: !info.official,
            switches: 0,
        };
        loop {
            let source = match self.swarm.best(info.store_hash(), job.left, &job.failed) {
                None if job.no_main_cache => bail!("nobody left who can deliver it"),
                Some(link) if job.no_main_cache => Source::Peer(link),
                Some(link) if !link.is_avoided() && !self.main_cache_is_faster(&job, &link, link.eta(job.left)) => {
                    Source::Peer(link)
                }
                _ => Source::MainCache,
            };
            debug!("{}: {:.1} MB left, asking {}", info.name(), job.left as f64 / 1e6, source.name());
            match (self.pull(&source, &mut job).await, source) {
                (Ok(Outcome::Done), _) => break,
                (Ok(Outcome::LookAgain), _) => job.switches += 1,
                (Ok(Outcome::Refused), Source::Peer(link)) => job.failed.push(link),
                (Err(Trouble::WithSource(e)), Source::Peer(link)) => {
                    info!("{} from {}: {e:#}", info.name(), link.id().fmt_short());
                    leave_alone(&link, &e);
                    job.failed.push(link);
                }
                (Err(Trouble::WithSource(e)), Source::MainCache) => {
                    debug!("{} from the main cache: {e:#}", info.name());
                    job.no_main_cache = true;
                }
                (Ok(Outcome::Refused), Source::MainCache) => job.no_main_cache = true,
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
        if job.no_main_cache {
            return false;
        }
        if time > WORTH_A_LOOK && self.cache.wants_measuring() {
            // with the biggest package nix asked for lately. a small one is over too soon
            let records = self.records.lock().unwrap();
            let biggest = records.values().filter(|info| info.official).max_by_key(|info| info.nar_size);
            tokio::spawn(self.cache.clone().measure(biggest.unwrap_or(job.info).clone()));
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
            Source::Peer(link) => {
                let answer = link.download(hash, &info.nar_hash, offset, size);
                match link.wait(answer, || self.has_choice(job, link)).await.map_err(WithSource)? {
                    Some(download) => Stream::Peer(link, download),
                    None => return Ok(Outcome::Refused),
                }
            }
            Source::MainCache => Stream::MainCache(self.cache.download(info, offset).await.map_err(WithSource)?),
        };
        if !job.sources.iter().any(|known| known.name() == source.name()) {
            job.sources.push(source.clone());
        }
        let mut looked = Instant::now();
        loop {
            let piece = match &mut stream {
                Stream::Peer(link, download) => link.wait(download.next(), || self.has_choice(job, link)).await,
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
                if self.other_peer(job, link).is_some_and(|other| other.eta(job.left) * 2 < link.eta(0))
                    || self.main_cache_is_faster(job, link, link.eta(0))
                {
                    return Ok(Outcome::LookAgain);
                }
            }
        }
    }

    /// The best of the other peers that could deliver the rest.
    fn other_peer(&self, job: &Job, link: &Arc<Link>) -> Option<Arc<Link>> {
        let others = [&job.failed[..], std::slice::from_ref(link)].concat();
        self.swarm.best(job.info.store_hash(), job.left, &others).filter(|other| !other.is_avoided())
    }

    /// Could anybody else deliver this? An official path is on the main cache. If nobody else has an
    /// own build, nix has to build it again, and that usually takes longer than any slow line.
    fn has_choice(&self, job: &Job, link: &Arc<Link>) -> bool {
        job.info.official || self.other_peer(job, link).is_some()
    }
}

/// This peer did not deliver. If it was just too slow, it stays the last resort.
fn leave_alone(link: &Link, e: &anyhow::Error) {
    let time = Duration::from_secs(60);
    if e.is::<Stalled>() { link.avoid(time) } else { link.bench(time) }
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
    /// It failed, or never had this path.
    no_main_cache: bool,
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

enum Stream<'a> {
    Peer(&'a Arc<Link>, link::Download),
    MainCache(cache::Download),
}

enum Outcome {
    Done,
    /// Somebody else would be done much sooner.
    LookAgain,
    /// The peer does not have it any more, has another build of it, or is busy.
    Refused,
}

enum Trouble {
    WithSource(anyhow::Error),
    WithEverything(anyhow::Error),
}
