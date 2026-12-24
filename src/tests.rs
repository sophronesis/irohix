//! Several machines in one process, some of them hostile. Nothing in here leaves this machine.

use std::{path::PathBuf, sync::Arc, time::Duration};

use iroh::{
    Endpoint, RelayMode, SecretKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
    tls::CaTlsConfig,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch},
    time::{Instant, sleep, timeout},
};

use crate::{
    cache::MainCache,
    http,
    link::{ALPN, prove},
    nar,
    narinfo::{NarInfo, Signed, TrustedKey, tests::sign},
    nix32,
    node::Node,
    store::Store,
    swarm::{Keys, Options, Swarm, http_client},
};

const PHRASE: &str = "purple tractors sing at midnight";
const NOWHERE: &str = "http://127.0.0.1:9";

/// A nix store with one path from the main cache and one that was built here.
struct Shop {
    dir: tempfile::TempDir,
    key: TrustedKey,
    official: Signed,
    own: String,
}

impl Shop {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let secret = SecretKey::from_bytes(&[7; 32]);
        let key =
            TrustedKey::parse(&format!("test-1:{}", data_encoding::BASE64.encode(secret.public().as_bytes()))).unwrap();

        let add = |hash: &str, signed: bool| {
            let path = store.join(format!("{hash}-thing"));
            nar::tests::sample(&path);
            let mut dump = vec![];
            nar::write(&path, 0, &mut dump).unwrap();
            let info = NarInfo {
                path: path.to_str().unwrap().into(),
                nar_hash: sha2::Digest::finalize(sha2::Digest::chain_update(sha2::Sha256::default(), &dump)).into(),
                nar_size: dump.len() as u64,
                refs: vec![],
                sigs: vec!["somebody-1:AAAA".into()],
                deriver: None,
                file: None,
            };
            if signed { sign(info, "test-1", &secret) } else { info }
        };
        let (official, own) = ("a".repeat(32), "b".repeat(32));
        let infos = [add(&official, true), add(&own, false)];

        let db = rusqlite::Connection::open(dir.path().join("db")).unwrap();
        db.execute_batch(
            "create table ValidPaths (id integer primary key, path text, hash text, narSize integer, deriver text, sigs text);
             create table Refs (referrer integer, reference integer);",
        )
        .unwrap();
        for info in &infos {
            let hash = format!("sha256:{}", data_encoding::HEXLOWER.encode(&info.nar_hash));
            db.execute(
                "insert into ValidPaths (path, hash, narSize, sigs) values (?, ?, ?, ?)",
                (&info.path, hash, info.nar_size as i64, info.sigs.join(" ")),
            )
            .unwrap();
        }
        let [info, _] = infos;
        Self { official: info.check(&official, &key).unwrap(), own, key, dir }
    }

    fn content(&self) -> Vec<u8> {
        let mut dump = vec![];
        nar::write(&PathBuf::from(&self.official.path), 0, &mut dump).unwrap();
        dump
    }

    /// A machine with this store, or with one it can't share anything from.
    async fn open(&self, phrase: Option<&str>, stocked: bool) -> Node {
        let key = if stocked {
            self.key.clone()
        } else {
            TrustedKey::parse("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=").unwrap()
        };
        let store =
            Store::open(&self.dir.path().join("db"), self.dir.path().join("store").to_str().unwrap(), key).unwrap();
        let ours = store.inventory().unwrap().refresh(&store).unwrap().unwrap();
        assert_eq!(ours.len(), usize::from(stocked), "only the official path is on offer");
        let options = Options {
            port: 0,
            beacon_port: 0,
            allow_relay: false,
            relay: Some(NOWHERE.parse().unwrap()),
            directory: NOWHERE.parse().unwrap(),
            tls: CaTlsConfig::embedded(),
        };
        // keep the sender, or everybody hangs up
        let ours = Box::leak(Box::new(watch::channel(Arc::new(ours)))).1.clone();
        let swarm = Swarm::start(Keys::new(phrase).unwrap(), SecretKey::generate(), options, Arc::new(store), ours)
            .await
            .unwrap();
        let cache = MainCache::new(http_client(&swarm.endpoint).unwrap(), NOWHERE, self.key.clone());
        Node::new(swarm, cache)
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "waited too long: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

/// `a` hears of `b`, the way it would from a beacon.
fn introduce(a: &Node, b: &Endpoint) {
    let port = b.bound_sockets().iter().find(|addr| addr.is_ipv4()).unwrap().port();
    a.swarm.meet(b.id(), Some(([127, 0, 0, 1], port).into()), true);
}

/// What nix gets if it asks `node` for the official path: the bytes, and if the end was reached.
async fn install(node: &Node, info: &Signed) -> (Vec<u8>, bool) {
    let (tx, mut rx) = mpsc::channel(4);
    let mut got = vec![];
    let (result, _) = tokio::join!(node.download(info, tx), async {
        while let Some(piece) = rx.recv().await {
            got.extend(piece);
        }
    });
    (got, result.is_ok())
}

#[tokio::test]
async fn friends_share_official_paths_only() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open(Some(PHRASE), true).await, shop.open(Some(PHRASE), false).await);
    // both dial at the same time
    introduce(&alice, &bob.swarm.endpoint);
    introduce(&bob, &alice.swarm.endpoint);
    let hash = shop.official.store_hash();
    until("bob knows what alice has", || bob.swarm.best(hash, 0, &[]).is_some()).await;

    // the main cache is out of reach, so the record comes from alice too
    let info = bob.offer(hash).await.expect("alice has it");
    let (got, complete) = install(&bob, &info).await;
    assert!(complete && got == shop.content());

    // guessing the hash of something alice built herself does not help
    let link = bob.swarm.links()[0].clone();
    assert!(link.record(&shop.own).await.unwrap().is_none());
    assert!(link.download(&shop.own, 0, 1000).await.unwrap().is_none());
    assert!(link.record("../../../../../etc/shadow-aaaaaa").await.is_err());

    sleep(Duration::from_secs(4)).await;
    assert_eq!((alice.swarm.links().len(), bob.swarm.links().len()), (1, 1), "one connection is enough");
}

#[tokio::test]
async fn strangers_stay_outside() {
    let shop = Shop::new();
    let alice = shop.open(Some(PHRASE), true).await;
    for phrase in [Some("green tractors sing at midnight"), None] {
        let mallory = shop.open(phrase, false).await;
        introduce(&mallory, &alice.swarm.endpoint);
        introduce(&alice, &mallory.swarm.endpoint);
        sleep(Duration::from_secs(1)).await;
        assert!(alice.swarm.links().is_empty() && mallory.swarm.links().is_empty());
    }

    // not even trying to prove anything, just asking
    let mallory = endpoint().await;
    let port = alice.swarm.endpoint.bound_sockets()[0].port();
    let addr = iroh::EndpointAddr::new(alice.swarm.endpoint.id()).with_ip_addr(([127, 0, 0, 1], port).into());
    let conn = mallory.connect(addr, ALPN).await.unwrap();
    for _ in 0..2 {
        let answer: anyhow::Result<Vec<u8>> = async {
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&[b"d", shop.official.store_hash().as_bytes(), &[0; 8]].concat()).await?;
            send.finish()?;
            Ok(recv.read_to_end(1 << 20).await?)
        }
        .await;
        assert!(answer.is_err());
    }
}

#[tokio::test]
async fn web_pages_get_no_answer() {
    let node = Arc::new(Shop::new().open(None, false).await);
    let listener = http::listen(0).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(http::serve(listener, node, watch::channel(Default::default()).1, 5));
    let ask = async |headers: &str| {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let question = format!("GET /status HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(question.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    };
    for fine in ["", "Host: 127.0.0.1:4764\r\n", "Host: localhost\r\n"] {
        assert!(ask(fine).await.contains("main cache"), "{fine}");
    }
    for browser in [
        "Host: 127.0.0.1:4764\r\nSec-Fetch-Site: cross-site\r\n",
        "Host: mallory.example:4764\r\n",
        "Host: 127.0.0.1.mallory.example\r\n",
        "Host: \r\n",
    ] {
        assert!(ask(browser).await.starts_with("HTTP/1.1 403"), "{browser}");
    }
}

#[tokio::test]
async fn beacons_only_reach_the_same_swarm() {
    let shop = Shop::new();
    let open = async |phrase| shop.open(phrase, false).await.swarm;
    let (alice, bob, carol) = (open(Some(PHRASE)).await, open(Some(PHRASE)).await, open(Some("another phrase")).await);
    let (near, far) = (([127, 0, 0, 1], 4765).into(), ([1, 2, 3, 4], 4765).into());

    let beacon = alice.beacon(true);
    let (id, addr, news) = bob.read_beacon(&beacon, near).unwrap();
    assert!(id == alice.endpoint.id() && addr.port() == alice.endpoint.bound_sockets()[0].port() && news);
    assert!(bob.read_beacon(&beacon, far).is_some(), "the phrase is proof enough, whatever the address");
    assert!(carol.read_beacon(&beacon, near).is_none());
    for i in 0..beacon.len() {
        let mut altered = beacon.clone();
        altered[i] ^= 1;
        assert!(bob.read_beacon(&altered, near).is_none());
        assert!(bob.read_beacon(&beacon[..i], near).is_none());
    }

    // without a phrase only our own network counts
    let (dave, erin) = (open(None).await, open(None).await);
    assert!(erin.read_beacon(&dave.beacon(false), near).is_some());
    assert!(erin.read_beacon(&dave.beacon(false), far).is_none());
}

async fn endpoint() -> Endpoint {
    Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled).alpns(vec![ALPN.to_vec()]).bind().await.unwrap()
}

/// A member that knows the phrase, claims to have the path, and then answers like `behave` says.
async fn hostile<F>(hash: &str, behave: impl Fn(u8, SendStream, RecvStream) -> F + Send + 'static) -> Endpoint
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, claim) = (endpoint().await, nix32::short(hash).to_be_bytes());
    let server = endpoint.clone();
    tokio::spawn(async move {
        let conn: Connection = server.accept().await.unwrap().await.unwrap();
        let proof = blake3::derive_key("irohix v1 proof", &seed());
        prove(&conn, &proof, [1; 8]).await.unwrap();
        let mut list = conn.open_uni().await.unwrap();
        list.write_all(&[&[0, 0, 0, 1, 0, 0, 0, 0], &claim[..]].concat()).await.unwrap();
        while let Ok((send, mut recv)) = conn.accept_bi().await {
            let mut kind = [0];
            recv.read_exact(&mut kind).await.unwrap();
            tokio::spawn(behave(kind[0], send, recv));
        }
        drop(list);
    });
    endpoint
}

/// Without a phrase.
fn seed() -> [u8; 32] {
    [0; 32]
}

#[tokio::test]
async fn hostile_members_achieve_nothing() {
    let shop = Shop::new();
    let content = shop.content();
    let pack = |data: &[u8]| zstd::encode_all(data, 3).unwrap();
    let altered = {
        let mut data = content.clone();
        data[500_000] ^= 1;
        pack(&data)
    };
    let mut bomb = zstd::Encoder::new(vec![], 1).unwrap();
    std::io::copy(&mut std::io::Read::take(std::io::repeat(0), 3 << 30), &mut bomb).unwrap();

    let answers: Vec<(&str, Vec<u8>, bool)> = vec![
        ("one altered byte", altered, true),
        ("too short", pack(&content[..400_000]), true),
        ("too long", pack(&[&content[..], b"more"].concat()), true),
        ("not packed", content.clone(), true),
        ("garbage", vec![0x5a; 100_000], true),
        ("nothing", vec![], true),
        ("3 GB of zeros", bomb.finish().unwrap(), true),
        ("stops, but stays connected", pack(&content)[..300].to_vec(), false),
    ];
    let mut tests = vec![];
    for (name, answer, finish) in answers {
        let (bob, info) = (shop.open(None, false).await, shop.official.clone());
        let size = content.len();
        tests.push(tokio::spawn(async move {
            let mallory = hostile(info.store_hash(), move |_, mut send, _| {
                let answer = answer.clone();
                async move {
                    let _ = send.write_all(&[1]).await;
                    let _ = send.write_all(&answer).await;
                    if finish {
                        let _ = send.finish();
                    }
                    let _ = send.stopped().await;
                }
            })
            .await;
            introduce(&bob, &mallory);
            until("connected", || bob.swarm.best(info.store_hash(), 0, &[]).is_some()).await;
            let (got, complete) = timeout(Duration::from_secs(15), install(&bob, &info)).await.expect("hangs");
            assert!(!complete, "{name}: accepted");
            assert!(got.len() < size, "{name}: nix got as many bytes as it expects");
            assert!(bob.swarm.best(info.store_hash(), 0, &[]).is_none(), "{name}: would be asked again");
        }));
    }
    for test in tests {
        test.await.unwrap();
    }
}

#[tokio::test]
async fn an_honest_peer_makes_up_for_a_hostile_one() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open(None, true).await, shop.open(None, false).await);
    // sends the first half and disappears
    let half = zstd::encode_all(&shop.content()[..350_000], 3).unwrap();
    let mallory = hostile(shop.official.store_hash(), move |_, mut send, _| {
        let half = half.clone();
        async move {
            let _ = send.write_all(&[1]).await;
            let _ = send.write_all(&half).await;
            let _ = send.finish();
            let _ = send.stopped().await;
        }
    })
    .await;
    let hash = shop.official.store_hash();
    introduce(&bob, &mallory);
    until("mallory is there", || bob.swarm.best(hash, 0, &[]).is_some()).await;
    introduce(&bob, &alice.swarm.endpoint);
    until("alice is there", || bob.swarm.links().iter().filter(|link| link.holdings() == 1).count() == 2).await;
    for _ in 0..3 {
        let (got, complete) = install(&bob, &shop.official).await;
        assert!(complete && got == shop.content());
    }
}

#[tokio::test]
async fn forged_records_are_refused() {
    let shop = Shop::new();
    let real = shop.official.render();
    let other_hash = nix32::encode(&[9; 32]);
    let real_hash = nix32::encode(&shop.official.nar_hash);
    let forged = [
        real.replace(&real_hash, &other_hash),
        real.replace("Sig: test-1:", "Sig: test-1:AAAA"),
        real.replace("References: ", &format!("References: {}-evil", "c".repeat(32))),
        real.lines().filter(|line| !line.starts_with("Sig")).collect::<Vec<_>>().join("\n"),
        "\0\u{ffff}: :\n".repeat(1000),
        String::new(),
    ];
    for text in forged {
        let bob = shop.open(None, false).await;
        let mallory = hostile(shop.official.store_hash(), move |_, mut send, _| {
            let text = text.clone();
            async move {
                let _ = send.write_all(&[1]).await;
                let _ = send.write_all(text.as_bytes()).await;
                let _ = send.finish();
                let _ = send.stopped().await;
            }
        })
        .await;
        introduce(&bob, &mallory);
        until("connected", || bob.swarm.best(shop.official.store_hash(), 0, &[]).is_some()).await;
        assert!(bob.offer(shop.official.store_hash()).await.is_none());
    }
}

#[tokio::test]
async fn absurd_lists_end_the_connection() {
    let shop = Shop::new();
    let bob = shop.open(None, false).await;
    let mallory = endpoint().await;
    introduce(&bob, &mallory);
    let conn = mallory.accept().await.unwrap().await.unwrap();
    prove(&conn, &blake3::derive_key("irohix v1 proof", &seed()), [1; 8]).await.unwrap();
    let mut list = conn.open_uni().await.unwrap();
    list.write_all(&[0xff; 8]).await.unwrap();
    timeout(Duration::from_secs(5), conn.closed()).await.expect("still connected");
    until("forgotten", || bob.swarm.links().is_empty()).await;
}
