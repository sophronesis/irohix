//! Several machines in one process, some of them hostile. Nothing in here leaves this machine.

use std::{path::PathBuf, sync::Arc, time::Duration};

use iroh::{
    Endpoint, RelayMode, SecretKey,
    endpoint::{SendStream, presets},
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
    link::{ALPN, Hello, prove},
    nar,
    narinfo::{NarInfo, Signed, Signer, Trust, TrustedKey},
    nix32,
    node::Node,
    store::Store,
    swarm::{Keys, Options, Swarm, http_client},
};

const PHRASE: &str = "purple tractors sing at midnight";
const NOWHERE: &str = "http://127.0.0.1:9";

/// A few nix stores, all with the same main cache.
struct Shop {
    dir: tempfile::TempDir,
    key: TrustedKey,
    /// A path from the main cache.
    official: Signed,
    /// One that was built here, and its build recipe.
    own: NarInfo,
    recipe: NarInfo,
}

/// What a machine has in its store.
#[derive(Clone, Copy, PartialEq)]
enum Stocked {
    Nothing,
    /// The official path, the own one and its recipe.
    Fully,
    /// The official path, but built here, with a different result.
    Differently,
}
use Stocked::{Differently, Fully, Nothing};

impl Shop {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let main_cache = Signer::new("test-1", SecretKey::from_bytes(&[7; 32]));
        let key = TrustedKey::parse(&main_cache.public().to_string()).unwrap();

        let add = |hash: char, name: &str| {
            let path = dir.path().join("store").join(format!("{}-{name}", hash.to_string().repeat(32)));
            nar::tests::sample(&path);
            let dump = content(path.to_str().unwrap());
            NarInfo {
                path: path.to_str().unwrap().into(),
                nar_hash: sha2::Digest::finalize(sha2::Digest::chain_update(sha2::Sha256::default(), &dump)).into(),
                nar_size: dump.len() as u64,
                refs: vec![],
                sigs: vec!["somebody-1:AAAA".into()],
                deriver: None,
                file: None,
            }
        };
        let (official, own, recipe) = (main_cache.sign(add('a', "thing")), add('b', "thing"), add('c', "thing.drv"));

        let stock = |name: &str, infos: &[&NarInfo]| {
            let db = rusqlite::Connection::open(dir.path().join(name)).unwrap();
            db.execute_batch(
                "create table ValidPaths (id integer primary key, path text, hash text, narSize integer, deriver text, sigs text);
                 create table Refs (referrer integer, reference integer);",
            )
            .unwrap();
            for info in infos {
                let hash = format!("sha256:{}", data_encoding::HEXLOWER.encode(&info.nar_hash));
                db.execute(
                    "insert into ValidPaths (path, hash, narSize, sigs) values (?, ?, ?, ?)",
                    (&info.path, hash, info.nar_size as i64, info.sigs.join(" ")),
                )
                .unwrap();
            }
        };
        stock("nothing", &[]);
        stock("full", &[&official, &own, &recipe]);
        stock("different", &[&NarInfo { nar_hash: [9; 32], sigs: vec![], ..official.clone() }]);
        Self { official: official.check(&"a".repeat(32), &key).unwrap(), own, recipe, key, dir }
    }

    /// The own build, the way members in unsafe mode vouch for it.
    fn vouched(&self) -> Signed {
        let signer = Keys::new(Some(PHRASE), true).unwrap().signer.unwrap();
        let trust = Trust { cache: self.key.clone(), swarm: Some(signer.clone()) };
        trust.check(signer.sign(self.own.clone()), hash(&self.own), true).unwrap()
    }

    /// A machine that only shares what is official.
    async fn open(&self, phrase: Option<&str>, stocked: Stocked) -> Node {
        self.start(Keys::new(phrase, false).unwrap(), stocked).await
    }

    /// One in unsafe mode.
    async fn open_unsafe(&self, stocked: Stocked) -> Node {
        self.start(Keys::new(Some(PHRASE), true).unwrap(), stocked).await
    }

    async fn start(&self, keys: Keys, stocked: Stocked) -> Node {
        let trust = Arc::new(Trust { cache: self.key.clone(), swarm: keys.signer.clone() });
        let db = match stocked {
            Nothing => "nothing",
            Fully => "full",
            Differently => "different",
        };
        let dir = self.dir.path();
        let store = Store::open(&dir.join(db), dir.join("store").to_str().unwrap(), trust.clone()).unwrap();
        let ours = store.inventory().unwrap().refresh(&store).unwrap().unwrap();
        let own = usize::from(keys.signer.is_some() && stocked != Nothing);
        assert_eq!(ours.official.len(), usize::from(stocked == Fully), "only the official path is for everybody");
        assert_eq!(ours.everything.len(), ours.official.len() + own, "the recipe is for nobody");
        let options = Options {
            port: 0,
            beacon_port: 0,
            allow_relay: false,
            relay: Some(NOWHERE.parse().unwrap()),
            directory: NOWHERE.parse().unwrap(),
            tls: CaTlsConfig::embedded(),
        };
        // keep the sender, or everybody hangs up
        let ours = Box::leak(Box::new(watch::channel(ours))).1.clone();
        let swarm = Swarm::start(keys, SecretKey::generate(), options, Arc::new(store), ours).await.unwrap();
        let cache = MainCache::new(http_client(&swarm.endpoint).unwrap(), NOWHERE, self.key.clone());
        Node::new(swarm, cache, trust)
    }
}

/// A path the way it goes over the wire.
fn content(path: &str) -> Vec<u8> {
    let mut dump = vec![];
    nar::write(&PathBuf::from(path), 0, &mut dump).unwrap();
    dump
}

fn hash(info: &NarInfo) -> &str {
    &info.path.rsplit_once('/').unwrap().1[..32]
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

/// What nix gets if it asks `node` for this path: the bytes, and if the end was reached.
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
    let (alice, bob) = (shop.open(Some(PHRASE), Fully).await, shop.open(Some(PHRASE), Nothing).await);
    // both dial at the same time
    introduce(&alice, &bob.swarm.endpoint);
    introduce(&bob, &alice.swarm.endpoint);
    let hash = shop.official.store_hash();
    until("bob knows what alice has", || bob.swarm.best(hash, 0, &[]).is_some()).await;

    // the main cache is out of reach, so the record comes from alice too
    let info = bob.offer(hash).await.expect("alice has it");
    let (got, complete) = install(&bob, &info).await;
    assert!(complete && got == content(&info.path));

    // guessing the hash of something alice built herself does not help
    stays_hidden(&bob, &shop.own).await;
    assert!(bob.swarm.links()[0].record("../../../../../etc/shadow-aaaaaa").await.is_err());

    sleep(Duration::from_secs(4)).await;
    assert_eq!((alice.swarm.links().len(), bob.swarm.links().len()), (1, 1), "one connection is enough");
}

/// `node` is connected to one machine that has this path but does not tell, whatever it is asked.
async fn stays_hidden(node: &Node, info: &NarInfo) {
    assert!(node.swarm.best(hash(info), 0, &[]).is_none());
    let link = node.swarm.links()[0].clone();
    assert!(link.record(hash(info)).await.unwrap().is_none());
    assert!(link.download(hash(info), &info.nar_hash, 0, 1000).await.unwrap().is_none());
}

#[tokio::test]
async fn in_unsafe_mode_friends_share_everything() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open_unsafe(Fully).await, shop.open_unsafe(Nothing).await);
    introduce(&bob, &alice.swarm.endpoint);
    until("bob knows what alice has", || bob.swarm.links().iter().any(|link| link.holdings() == 2)).await;
    for (info, official) in [(&*shop.official, true), (&shop.own, false)] {
        let signed = bob.offer(hash(info)).await.expect("alice has it");
        assert!(signed.official == official && signed.nar_hash == info.nar_hash);
        // nix knows the swarm's key only if somebody told it
        let nix = NarInfo::parse(&signed.render()).unwrap();
        assert_eq!(nix.check(hash(info), &shop.key).is_ok(), official);
        let (got, complete) = install(&bob, &signed).await;
        assert!(complete && got == content(&info.path));
    }
    stays_hidden(&bob, &shop.recipe).await;
}

#[tokio::test]
async fn unsafe_mode_takes_two() {
    let shop = Shop::new();
    let (safe, wild) = (shop.open(Some(PHRASE), Fully).await, shop.open_unsafe(Fully).await);
    introduce(&safe, &wild.swarm.endpoint);
    for node in [&safe, &wild] {
        until("connected", || node.swarm.best(hash(&shop.official), 0, &[]).is_some()).await;
        stays_hidden(node, &shop.own).await;
    }

    // a member that says it is not in unsafe mode, but sends such a record anyway
    let record = shop.vouched().render();
    for says_so in [true, false] {
        let bob = shop.open_unsafe(Nothing).await;
        let keys = Keys::new(Some(PHRASE), says_so).unwrap();
        let mallory = hostile(keys, hash(&shop.own), record.clone().into_bytes(), false).await;
        introduce(&bob, &mallory);
        until("connected", || bob.swarm.best(hash(&shop.own), 0, &[]).is_some()).await;
        assert_eq!(bob.offer(hash(&shop.own)).await.is_some(), says_so);
    }
}

#[tokio::test]
async fn another_build_of_an_official_path_is_no_reason_to_be_angry() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open_unsafe(Differently).await, shop.open_unsafe(Nothing).await);
    introduce(&bob, &alice.swarm.endpoint);
    until("alice is there", || bob.swarm.best(hash(&shop.official), 0, &[]).is_some()).await;
    let (got, complete) = install(&bob, &shop.official).await;
    assert!(!complete && got.is_empty(), "she has something else");
    assert!(!bob.swarm.links()[0].is_benched(), "and she said so");

    let carol = shop.open_unsafe(Fully).await;
    introduce(&bob, &carol.swarm.endpoint);
    until("carol is there", || bob.swarm.links().iter().any(|link| link.holdings() == 2)).await;
    let (got, complete) = install(&bob, &shop.official).await;
    assert!(complete && got == content(&shop.official.path));
}

#[tokio::test]
async fn strangers_stay_outside() {
    let shop = Shop::new();
    let alice = shop.open(Some(PHRASE), Fully).await;
    for phrase in [Some("green tractors sing at midnight"), None] {
        let mallory = shop.open(phrase, Nothing).await;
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
            let question = [b"d", hash(&shop.official).as_bytes(), &shop.official.nar_hash, &[0; 8]].concat();
            send.write_all(&question).await?;
            send.finish()?;
            Ok(recv.read_to_end(1 << 20).await?)
        }
        .await;
        assert!(answer.is_err());
    }
}

/// Asks the local binary cache of `node` for a file, with a client as simple as it gets.
async fn local_cache(node: Node) -> impl AsyncFn(&str, &str) -> Vec<u8> {
    let listener = http::listen(0).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(http::serve(listener, Arc::new(node), watch::channel(Default::default()).1, 5));
    async move |file: &str, headers: &str| {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let question = format!("GET /{file} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(question.as_bytes()).await.unwrap();
        let mut answer = vec![];
        stream.read_to_end(&mut answer).await.unwrap();
        answer
    }
}

#[tokio::test]
async fn nix_gets_the_content_it_was_promised() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open_unsafe(Fully).await, shop.open_unsafe(Nothing).await);
    introduce(&bob, &alice.swarm.endpoint);
    until("alice is there", || bob.swarm.best(hash(&shop.own), 0, &[]).is_some()).await;
    let ask = local_cache(bob).await;
    let address = |nar_hash: &[u8; 32]| format!("nar/{}-{}.nar", hash(&shop.own), nix32::encode(nar_hash));

    // nix may still remember the record from last week, so it can ask for the content right away
    for _ in 0..2 {
        assert!(ask(&address(&shop.own.nar_hash), "").await.ends_with(&content(&shop.own.path)));
        let record = String::from_utf8(ask(&format!("{}.narinfo", hash(&shop.own)), "").await).unwrap();
        assert!(record.contains(&format!("URL: {}\n", address(&shop.own.nar_hash))));
    }
    // it lost the connection in the middle. then there is no point in continuing here
    let gone = ask(&address(&shop.own.nar_hash), "Range: bytes=1000-\r\n").await;
    assert!(gone.starts_with(b"HTTP/1.1 404"));

    // nix remembers a record, but that was another build than the one alice has now
    assert!(ask(&address(&[9; 32]), "").await.starts_with(b"HTTP/1.1 404"));
    for nonsense in ["nar/x.nar".into(), format!("nar/{}.nar", hash(&shop.own)), address(&[9; 32]).replace('-', "/")] {
        assert!(ask(&nonsense, "").await.starts_with(b"HTTP/1.1 404"), "{nonsense}");
    }
}

#[tokio::test]
async fn web_pages_get_no_answer() {
    let ask = local_cache(Shop::new().open(None, Nothing).await).await;
    let ask = async |headers: &str| String::from_utf8(ask("status", headers).await).unwrap();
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
    let open = async |phrase| shop.open(phrase, Nothing).await.swarm;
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

/// A member that says it has these paths, and does this with every question.
async fn member<F>(keys: Keys, hashes: &[&str], answer: impl Fn(Vec<u8>, SendStream) -> F + Send + 'static) -> Endpoint
where
    F: Future<Output = ()> + Send + 'static,
{
    let endpoint = endpoint().await;
    let mut claim = [(hashes.len() as u32).to_be_bytes(), [0; 4]].concat();
    claim.extend(hashes.iter().flat_map(|hash| nix32::short(hash).to_be_bytes()));
    let server = endpoint.clone();
    tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        prove(&conn, &keys.proof, Hello { run: [1; 8], everything: keys.signer.is_some() }).await.unwrap();
        let mut list = conn.open_uni().await.unwrap();
        list.write_all(&claim).await.unwrap();
        while let Ok((send, mut recv)) = conn.accept_bi().await {
            let question = recv.read_to_end(1000).await.unwrap_or_default();
            tokio::spawn(answer(question, send));
        }
        drop(list);
    });
    endpoint
}

/// A member that claims to have the path. This is its answer to all questions, and then it either
/// ends the answer or `stalls`.
async fn hostile(keys: Keys, hash: &str, answer: Vec<u8>, stalls: bool) -> Endpoint {
    let answer = [&[1], &answer[..]].concat();
    member(keys, &[hash], move |_, mut send| {
        let answer = answer.clone();
        async move {
            let _ = send.write_all(&answer).await;
            if !stalls {
                let _ = send.finish();
            }
            let _ = send.stopped().await;
        }
    })
    .await
}

/// Of the swarm that is open for everybody.
fn no_phrase() -> Keys {
    Keys::new(None, false).unwrap()
}

#[tokio::test]
async fn hostile_members_achieve_nothing() {
    let shop = Shop::new();
    let content = content(&shop.official.path);
    let pack = |data: &[u8]| zstd::encode_all(data, 3).unwrap();
    let altered = {
        let mut data = content.clone();
        data[500_000] ^= 1;
        pack(&data)
    };
    let mut bomb = zstd::Encoder::new(vec![], 1).unwrap();
    std::io::copy(&mut std::io::Read::take(std::io::repeat(0), 3 << 30), &mut bomb).unwrap();

    let answers: Vec<(&str, Vec<u8>, bool)> = vec![
        ("one altered byte", altered, false),
        ("too short", pack(&content[..400_000]), false),
        ("too long", pack(&[&content[..], b"more"].concat()), false),
        ("not packed", content.clone(), false),
        ("garbage", vec![0x5a; 100_000], false),
        ("nothing", vec![], false),
        ("3 GB of zeros", bomb.finish().unwrap(), false),
        ("stops, but stays connected", pack(&content)[..300].to_vec(), true),
    ];
    let mut tests = vec![];
    for (name, answer, stalls) in answers {
        let (bob, info) = (shop.open(None, Nothing).await, shop.official.clone());
        let size = content.len();
        tests.push(tokio::spawn(async move {
            let mallory = hostile(no_phrase(), info.store_hash(), answer, stalls).await;
            introduce(&bob, &mallory);
            until("connected", || bob.swarm.best(info.store_hash(), 0, &[]).is_some()).await;
            let (got, complete) = timeout(Duration::from_secs(15), install(&bob, &info)).await.expect("hangs");
            assert!(!complete, "{name}: accepted");
            assert!(got.len() < size, "{name}: nix got as many bytes as it expects");
            let next = bob.swarm.best(info.store_hash(), 0, &[]);
            assert!(next.is_none_or(|link| stalls && link.is_avoided()), "{name}: would be asked first again");
        }));
    }
    for test in tests {
        test.await.unwrap();
    }
}

#[tokio::test]
async fn an_honest_peer_makes_up_for_a_hostile_one() {
    let shop = Shop::new();
    let (alice, bob) = (shop.open(None, Fully).await, shop.open(None, Nothing).await);
    let (hash, content) = (shop.official.store_hash(), content(&shop.official.path));
    // sends the first half and disappears
    let half = zstd::encode_all(&content[..350_000], 3).unwrap();
    let mallory = hostile(no_phrase(), hash, half, false).await;
    introduce(&bob, &mallory);
    until("mallory is there", || bob.swarm.best(hash, 0, &[]).is_some()).await;
    introduce(&bob, &alice.swarm.endpoint);
    until("alice is there", || bob.swarm.links().iter().filter(|link| link.holdings() == 1).count() == 2).await;
    for _ in 0..3 {
        let (got, complete) = install(&bob, &shop.official).await;
        assert!(complete && got == content);
    }
}

#[tokio::test]
async fn forged_records_are_refused() {
    let shop = Shop::new();
    let hash = shop.official.store_hash();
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
    let mut tests = vec![];
    for text in forged {
        // unsafe mode makes no difference: the swarm did not sign any of these either
        for bob in [shop.open(Some(PHRASE), Nothing).await, shop.open_unsafe(Nothing).await] {
            let (text, hash) = (text.clone(), hash.to_owned());
            tests.push(tokio::spawn(async move {
                let keys = Keys::new(Some(PHRASE), true).unwrap();
                let mallory = hostile(keys, &hash, text.into_bytes(), false).await;
                introduce(&bob, &mallory);
                until("connected", || bob.swarm.best(&hash, 0, &[]).is_some()).await;
                assert!(bob.offer(&hash).await.is_none());
            }));
        }
    }
    for test in tests {
        test.await.unwrap();
    }
}

#[tokio::test]
async fn absurd_lists_end_the_connection() {
    let shop = Shop::new();
    let bob = shop.open(None, Nothing).await;
    let mallory = endpoint().await;
    introduce(&bob, &mallory);
    let conn = mallory.accept().await.unwrap().await.unwrap();
    prove(&conn, &no_phrase().proof, Hello { run: [1; 8], everything: false }).await.unwrap();
    let mut list = conn.open_uni().await.unwrap();
    list.write_all(&[0xff; 8]).await.unwrap();
    timeout(Duration::from_secs(5), conn.closed()).await.expect("still connected");
    until("forgotten", || bob.swarm.links().is_empty()).await;
}

/// Bob, and a friend who takes `official` and `own` seconds to start with his answer about the
/// official path and about his own build. After that the content takes 8 s.
async fn bob_and_a_slow_friend(shop: &Shop, official: u64, own: u64) -> Node {
    let paths = [(&*shop.official, official), (&shop.own, own)];
    let answers = paths.map(|(info, late)| (zstd::encode_all(&content(&info.path)[..], 3).unwrap(), late));
    let keys = Keys::new(Some(PHRASE), true).unwrap();
    let hashes = paths.map(|(info, _)| hash(info));
    let friend = member(keys, &hashes, move |question, mut send| {
        let (packed, late) = answers[usize::from(question[1] == b'b')].clone();
        async move {
            sleep(Duration::from_secs(late)).await;
            let _ = send.write_all(&[1]).await;
            for piece in packed.chunks(packed.len() / 40) {
                let _ = send.write_all(piece).await;
                sleep(Duration::from_millis(200)).await;
            }
        }
    });
    let (bob, friend) = tokio::join!(shop.open_unsafe(Nothing), friend);
    introduce(&bob, &friend);
    until("connected", || bob.swarm.links().iter().any(|link| link.holdings() == 2)).await;
    bob
}

#[tokio::test]
async fn on_a_busy_line_everything_takes_its_turn() {
    let shop = Shop::new();
    let own = shop.vouched();
    // while one package comes in, the first byte of the other one is still in the queue
    let test = async |official, own_build| {
        let bob = bob_and_a_slow_friend(&shop, official, own_build).await;
        let (a, b) = tokio::join!(install(&bob, &shop.official), install(&bob, &own));
        assert!(a.1 && a.0 == content(&shop.official.path), "{official} {own_build}: official");
        assert!(b.1 && b.0 == content(&own.path), "{official} {own_build}: own");
    };
    tokio::join!(test(0, 7), test(7, 0));
}

#[tokio::test]
async fn own_builds_are_worth_waiting_for() {
    let shop = Shop::new();
    let bob = bob_and_a_slow_friend(&shop, 7, 7).await;
    let (_, complete) = install(&bob, &shop.official).await;
    assert!(!complete, "the main cache should have it, so it is not worth it");
    let (got, complete) = install(&bob, &shop.vouched()).await;
    assert!(complete && got == content(&shop.own.path), "nobody else has it");
}

#[tokio::test]
async fn nobody_waits_for_a_friend_who_fell_asleep() {
    let shop = Shop::new();
    let bob = bob_and_a_slow_friend(&shop, 1000, 1000).await;
    let another_friend = async {
        sleep(Duration::from_secs(1)).await; // so the sleeping one is asked first
        let alice = shop.open_unsafe(Fully).await;
        introduce(&bob, &alice.swarm.endpoint);
        alice
    };
    let question = timeout(Duration::from_secs(15), bob.offer(hash(&shop.own)));
    let (answer, _alice) = tokio::join!(question, another_friend);
    let info = answer.expect("still waiting for the first one").expect("alice has it");
    let (got, complete) = install(&bob, &info).await;
    assert!(complete && got == content(&shop.own.path));
}
