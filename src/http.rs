//! The side nix talks to: a binary cache on localhost.

use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use iroh::TransportAddr;
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
};
use tokio_stream::{StreamExt, once, wrappers::ReceiverStream};
use tracing::info;

use crate::{nix32, node::Node, store::Stock};

pub async fn listen(port: u16) -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.with_context(|| format!("can't listen on 127.0.0.1:{port}"))
}

pub async fn serve(listener: TcpListener, node: Arc<Node>, ours: watch::Receiver<Stock>, priority: u32) -> Result<()> {
    let cache_info = format!("StoreDir: /nix/store\nWantMassQuery: 1\nPriority: {priority}\n");
    let app = Router::new()
        .route("/nix-cache-info", get(|| async { cache_info }))
        .route("/{file}", get(narinfo))
        .route("/nar/{file}", get(nar))
        .route("/status", get(async move |State(node): State<Arc<Node>>| status(&node, &ours.borrow())))
        .layer(middleware::from_fn(no_browsers))
        .with_state(node);
    Ok(axum::serve(listener, app).await?)
}

/// Only nix and `irohix status` have business here. A web page could make a browser on this machine
/// ask who our peers are and what they have, also under a name of its own that leads to 127.0.0.1.
async fn no_browsers(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let host = headers.get(header::HOST).map_or("localhost", |host| host.to_str().unwrap_or_default());
    let name = host.split_once(':').map_or(host, |(name, _)| name);
    if !["localhost", "127.0.0.1"].contains(&name) || headers.contains_key("sec-fetch-site") {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// `<store hash>.narinfo`
async fn narinfo(State(node): State<Arc<Node>>, Path(file): Path<String>) -> Response {
    let hash = file.strip_suffix(".narinfo").filter(|hash| nix32::is_store_hash(hash));
    let Some(hash) = hash else { return StatusCode::NOT_FOUND.into_response() };
    match node.offer(hash).await {
        Some(info) => ([(header::CONTENT_TYPE, "text/x-nix-narinfo")], info.render()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `<store hash>-<hash of the content>.nar`
async fn nar(State(node): State<Arc<Node>>, Path(file): Path<String>, asked: HeaderMap) -> Response {
    if asked.contains_key(header::RANGE) {
        // the rest of something we could not finish, see below. everybody was asked already
        return StatusCode::NOT_FOUND.into_response();
    }
    let hashes = file.strip_suffix(".nar").and_then(|file| {
        let (hash, nar_hash) = file.split_once('-')?;
        nix32::is_store_hash(hash).then_some((hash, nix32::decode(nar_hash)?))
    });
    let Some((hash, nar_hash)) = hashes else { return StatusCode::NOT_FOUND.into_response() };
    let Some(info) = node.record(hash, Some(nar_hash)).await else { return StatusCode::NOT_FOUND.into_response() };
    let size = info.nar_size;

    let (tx, mut pieces) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Err(e) = node.download(&info, tx).await {
            info!("{} not delivered: {e:#}", info.name());
        }
    });
    // promise nix nothing before the first bytes are here
    let Some(first) = pieces.recv().await else { return StatusCode::NOT_FOUND.into_response() };
    // if nobody can deliver the rest, the body ends too early. a cache that can't continue in the
    // middle is a broken one for nix, and it may give up. so say we can, and then that the rest is
    // gone: nix turns to the main cache, or builds the path itself
    let body = once(first).chain(ReceiverStream::new(pieces)).map(Ok::<_, io::Error>);
    let headers = [
        (header::CONTENT_TYPE, "application/x-nix-nar".to_owned()),
        (header::CONTENT_LENGTH, size.to_string()),
        (header::ACCEPT_RANGES, "bytes".to_owned()),
    ];
    (headers, Body::from_stream(body)).into_response()
}

fn status(node: &Node, ours: &Stock) -> String {
    let swarm = &node.swarm;
    let speed = |speed: Option<f64>| speed.map(|speed| format!("{:.1} MB/s", speed / 1e6));
    let main_cache = match speed(node.cache.speed()) {
        _ if !node.cache.is_up() => "not reachable".into(),
        Some(speed) => format!("ok, {speed}"),
        None => "ok".into(),
    };
    let mut text = format!(
        "id          {}\nswarm       {}\nmain cache  {main_cache}\nsharing     {ours}\npeers       {}\n",
        swarm.endpoint.id().fmt_short(),
        if swarm.is_private() { "private" } else { "open, LAN only" },
        swarm.links().len(),
    );
    for link in swarm.links() {
        let (route, ping) = match link.route() {
            Some((TransportAddr::Ip(addr), ping)) => (format!("direct {addr}"), ping),
            Some((TransportAddr::Relay(url), ping)) => (format!("through relay {url}"), ping),
            Some((other, ping)) => (format!("{other:?}"), ping),
            None => ("no route yet".into(), Duration::ZERO),
        };
        let speed = speed(link.measured_speed()).unwrap_or("-".into());
        text += &format!(
            "\n{}  {route}\n  ping {:.1} ms, speed {speed}, has {} paths, got {:.1} MB, sent {:.1} MB{}{}{}\n",
            link.id().fmt_short(),
            ping.as_secs_f64() * 1e3,
            link.holdings(),
            link.received.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6,
            link.sent.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6,
            match (link.is_benched(), link.is_avoided()) {
                (true, _) => ", ignored for now",
                (_, true) => ", stalled",
                _ => "",
            },
            if swarm.may_carry(link.as_ref()) { "" } else { ", relay only: not used for packages" },
            if swarm.shares_everything() && !link.everything { ", not in unsafe mode" } else { "" },
        );
    }
    text
}
