//! The main cache, cache.nixos.org or whatever cache signs the paths we share: its official
//! records, its speed, and its own copies for when it is faster than every peer.

use std::{
    error::Error,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use reqwest::{Response, StatusCode};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::{
    link::REMEMBER_SPEED,
    narinfo::{NarInfo, Signed, TrustedKey},
    unpack::Unpacker,
};

/// How long we load something to see how fast the cache is, and how much at most.
const SAMPLE_TIME: Duration = Duration::from_millis(500);
const SAMPLE_SIZE: usize = 20_000_000;
/// How long we leave it alone after it did not answer. Doubles every time.
const FIRST_PAUSE: Duration = Duration::from_secs(2);
const LAST_PAUSE: Duration = Duration::from_secs(60);
/// Servers keep an unused connection at least this long.
const STAYS_OPEN: Duration = Duration::from_secs(45);

pub struct MainCache {
    http: reqwest::Client,
    url: String,
    pub key: TrustedKey,
    /// Until when we leave it alone, and how long that is. Zero: it answered the last time.
    pause: Mutex<(Instant, Duration)>,
    /// When we last used the connection.
    used: tokio::sync::Mutex<Option<Instant>>,
    /// Bytes per second, 0 if not known yet.
    speed: Mutex<f64>,
    /// When to measure that again.
    measure_at: Mutex<Instant>,
}

impl MainCache {
    pub fn new(http: reqwest::Client, url: &str, key: TrustedKey) -> Self {
        let url = url.trim_end_matches('/').into();
        let now = Instant::now();
        let (pause, measure_at) = (Mutex::new((now, Duration::ZERO)), Mutex::new(now));
        Self { http, url, key, pause, used: Default::default(), speed: Default::default(), measure_at }
    }

    pub fn is_up(&self) -> bool {
        self.pause.lock().unwrap().0 <= Instant::now()
    }

    /// Nix asks for a hundred things at once. If there is no connection yet, one request opens it
    /// and the others wait and share it, instead of opening a hundred.
    async fn get(&self, file: &str) -> Result<Response> {
        let mut used = self.used.lock().await;
        ensure!(self.is_up(), "main cache did not answer a moment ago");
        if used.is_none_or(|at| at.elapsed() > STAYS_OPEN) {
            self.send("nix-cache-info").await?.bytes().await?;
        }
        *used = Some(Instant::now());
        drop(used);
        self.send(file).await
    }

    async fn send(&self, file: &str) -> Result<Response> {
        let answer = self.http.get(format!("{}/{file}", self.url)).send().await;
        let answer = answer.and_then(|answer| match answer.status().is_server_error() {
            true => answer.error_for_status(),
            false => Ok(answer),
        });
        let mut pause = self.pause.lock().unwrap();
        match &answer {
            Ok(_) => pause.1 = Duration::ZERO,
            // many requests fail at the same time, that counts as one
            Err(e) if pause.0 <= Instant::now() => {
                pause.1 = (pause.1 * 2).clamp(FIRST_PAUSE, LAST_PAUSE);
                pause.0 = Instant::now() + pause.1;
                let reason = e.source().map_or(e.to_string(), |source| source.to_string());
                info!("main cache not reachable, doing without it for {} s: {reason}", pause.1.as_secs());
            }
            Err(_) => {}
        }
        Ok(answer?)
    }

    /// The official record. `None`: the cache does not have the path. `Err`: no answer.
    pub async fn record(&self, store_hash: &str) -> Result<Option<Signed>> {
        let answer = self.get(&format!("{store_hash}.narinfo")).await?;
        if matches!(answer.status(), StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) {
            return Ok(None);
        }
        let text = answer.error_for_status()?.text().await?;
        match NarInfo::parse(&text).and_then(|info| info.check(store_hash, &self.key)) {
            Ok(info) => Ok(Some(info)),
            Err(e) => {
                warn!("the main cache's own record of {store_hash} is no good: {e:#}");
                Ok(None)
            }
        }
    }

    // ---- its copies ----

    /// Starts getting the content of a path, from byte `skip` on. The cache can only start at
    /// zero, so that takes as long as getting all of it.
    pub async fn download(&self, info: &Signed, skip: u64) -> Result<Download> {
        let (answer, compression) = self.open(info).await?;
        let unpacker = match &*compression {
            "zstd" => Unpacker::zstd(27)?,
            "none" => Unpacker::plain(),
            // a few old packages. nix can get those itself
            other => bail!("packed with {other}"),
        };
        Ok(Download { answer, unpacker, skip })
    }

    /// The file with the content, and how it is packed.
    async fn open(&self, info: &Signed) -> Result<(Response, String)> {
        let (url, compression) = match &info.file {
            Some(file) => file.clone(),
            None => {
                let record = self.get(&format!("{}.narinfo", info.store_hash())).await?.error_for_status()?;
                NarInfo::parse(&record.text().await?)?.file.context("incomplete record")?
            }
        };
        Ok((self.get(&url).await?.error_for_status()?, compression))
    }

    // ---- its speed ----

    /// Bytes per second as they come over the network. `None` if not known, or if it is down.
    pub fn speed(&self) -> Option<f64> {
        Some(*self.speed.lock().unwrap()).filter(|speed| *speed > 0.0 && self.is_up())
    }

    /// Whoever gets a yes has to do it.
    pub fn wants_measuring(&self) -> bool {
        let mut at = self.measure_at.lock().unwrap();
        let yes = *at <= Instant::now() && self.is_up();
        if yes {
            *at = Instant::now() + REMEMBER_SPEED;
        }
        yes
    }

    /// Finds out how fast it is from here, by loading a bit of this package.
    pub async fn measure(self: Arc<Self>, info: Signed) {
        let result = timeout(SAMPLE_TIME * 6, self.sample(&info)).await;
        if let Err(e) = result.unwrap_or_else(|e| Err(e.into())) {
            debug!("could not measure the main cache with {}: {e:#}", info.name());
            *self.measure_at.lock().unwrap() = Instant::now() + Duration::from_secs(5);
        }
        debug!("the main cache delivers {:.1} MB/s", *self.speed.lock().unwrap() / 1e6);
    }

    async fn sample(&self, info: &Signed) -> Result<()> {
        let (mut answer, _) = self.open(info).await?;
        let (started, mut bytes) = (Instant::now(), 0);
        let speed = |bytes: usize| bytes as f64 / started.elapsed().max(SAMPLE_TIME / 10).as_secs_f64();
        while started.elapsed() < SAMPLE_TIME
            && bytes < SAMPLE_SIZE
            && let Some(chunk) = answer.chunk().await?
        {
            bytes += chunk.len();
            // the first moments are slower than the rest. so it is at least this fast
            let mut known = self.speed.lock().unwrap();
            *known = known.max(speed(bytes));
        }
        *self.speed.lock().unwrap() = speed(bytes);
        Ok(())
    }
}

/// A NAR on its way to us.
pub struct Download {
    answer: Response,
    unpacker: Unpacker,
    skip: u64,
}

impl Download {
    /// The next piece, unpacked but unchecked. `None` at the end.
    pub async fn next(&mut self) -> Result<Option<Bytes>> {
        loop {
            while let Some(mut piece) = self.unpacker.next()? {
                let skipped = self.skip.min(piece.len() as u64);
                self.skip -= skipped;
                piece.advance(skipped as usize);
                if !piece.is_empty() {
                    return Ok(Some(piece));
                }
            }
            let Some(chunk) = self.answer.chunk().await? else { return Ok(None) };
            self.unpacker.feed(chunk);
        }
    }
}
