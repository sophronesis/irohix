# irohix - how it works

## how a download goes

```
bob$ nixos-rebuild switch

nix ──1. have X?──────────> irohix (bob, 127.0.0.1) ──2. signed hash of X?──> cache.nixos.org
    <──3. yes, signed hash─┘       │                                          (or alice's signed copy,
    ──4. give me X────────>        └──5. X, straight from the store──> irohix (alice)       if offline)
    <──6. bytes, hashed on the way through
nix checks signature + hash again, then installs X
```

1. nix asks irohix first. irohix knows from memory who has what. nobody has X: it says no at once, and nix
   goes to cache.nixos.org as if irohix was not there.
2. somebody has X: irohix gets the official record of X (the "narinfo": hash, size, references, signature)
   from cache.nixos.org and checks the signature against the pinned key.
3. nix gets that record unchanged, except for the download url.
4. - 6. the bytes come from whoever is done first, and are hashed while they pass through.

who is done first: `ping + what is queued there already / measured speed`, lowest wins, looked at again twice
a second. several packages at once spread over several peers. if a source gets slow, stalls or dies, the next
one continues **at the same byte**, which works because a path has the same NAR on every machine.

cache.nixos.org is one of the sources. irohix loads half a second's worth from it to know its speed, and
takes over from there if it is at least 1.5x faster than the peer and would be done sooner although it has to
start at zero. nix does not notice any of this.

slow is not gone: on a slow line everything stands in one long queue, and the first byte of a package can take
half a minute. so a peer only counts as stalled if **nothing at all** came from it for 5 s, or for 4 pings if that is
longer (20 s at most). then the next source takes over, and for a minute this peer is only asked for what nobody
else has. an own build that only this peer has gets a minute, because the alternative is to build it again. if the
peer is really gone, iroh closes the connection 30 s after its last sign of life.

the last piece is held back until the hash of everything is right. if it is not, irohix cuts the connection,
ignores that peer for 10 minutes, and nix takes cache.nixos.org.

if nobody can deliver the rest, the connection ends in the middle. nix would call that an error, and give up if no
other cache has the path. so irohix says it could continue at any byte. nix comes back for the rest, hears that it
is gone, and goes on as if it had never been there: next cache, or it builds the path itself.

## the one check

everything rests on `NarInfo::check` in `src/narinfo.rs`. a record only becomes a `Signed` if the pinned key
signed it, and the rest of the program only works with `Signed`. so it does not matter who handed the record
over: cache.nixos.org, our own database or a peer. what the signature does not cover is dropped from a peer's
record. the list of paths we offer goes through the same check, which is why own builds stay invisible.

## unsafe mode

own builds have no signature from cache.nixos.org. in unsafe mode there is a second key for them, `irohix-swarm-1`.
it is made from the phrase, so every member has it.

- **the sender signs** at the moment somebody asks. the store and nix's database are not touched.
- **the check is the same**, with one more key (`Trust` in `src/narinfo.rs`). it only counts between two machines
  that both said they are in unsafe mode. that is part of the proof at the start of a connection. towards all others
  own builds look like something we don't have.
- **nix keeps checking signatures.** the simpler way would be `?trusted=true` for our address: then nix checks
  nothing at all, and any program that takes the port while irohix is down can hand root anything it likes. instead
  `irohix-trust.service` writes the public key to `/run/irohix-trust/nix.conf`, and nix.conf includes that file. it
  can't be in nix.conf itself, because the phrase is not known while the configuration is built.
- **cache.nixos.org goes first.** its record is asked for before any peer's. only if it does not have the path, or
  can't be reached, the swarm's signature is enough.
- **two builds of one path can differ.** so a question for content says which content, by its hash. a peer with
  another build answers "don't have it" instead of sending something that looks like an attack. the download address
  nix gets carries the hash too, because nix remembers records for up to 30 days.

## how machines find each other

- **LAN**: every machine calls out its id on udp 4765, to the broadcast address of each of its networks. at
  the start, when the networks change, and every 30 s. the packet carries a tag only the same swarm can
  compute, so two swarms on one LAN ignore each other. not mdns, because the usual library only talks on the
  interface of the default route: that finds nobody on a laptop with a vpn.
- **internet**: the phrase becomes a keypair (argon2id, so guessing is slow). members sign themselves into one
  small record under that key, on the directory server iroh uses anyway. whoever knows the phrase finds the
  record and dials the others. iroh does the rest: it punches through the routers, and picks the best of all
  direct paths, LAN included.
- **proof**: both sides show that they know the phrase, bound to that one encrypted connection, so it can't be
  replayed. without a phrase only private addresses in a directly attached network are let in.
- **relays** are only for meeting. if no direct path comes up, peers don't carry packages.
- both sides may dial at the same moment. then both keep the connection the smaller id dialed.

## wire format

alpn `irohix/2`, numbers big endian.

| stream | sent | answer |
|---|---|---|
| first one, by the dialer | run number, mode, proof | run number, mode, proof |
| one each way, stays open | counts, short hashes added, removed | - |
| one per question | `r`, store hash | 1, signed record |
| one per question | `d`, store hash, NAR hash, offset | 1, NAR from that offset, zstd |

no path, other content, or too busy: a single 0. the run number changes on every start, so a restarted peer
replaces its own dead connection right away. mode is 1 in unsafe mode, and the proof covers it.

not iroh-blobs: that wants every file hashed with blake3 up front. nix already gives us a signed sha256 of the
whole NAR, and NARs are cheap to produce on the fly.

## files

| file | job |
|---|---|
| `narinfo.rs`, `nix32.rs` | the records and the check |
| `store.rs` | nix's database, read-only: what may be shared |
| `nar.rs` | writes a path as a NAR, from any byte on |
| `swarm.rs` | finding peers, staying connected, picking one |
| `link.rs` | one connection: the wire format, and how fast the peer is |
| `cache.rs` | cache.nixos.org: records, speed, content |
| `node.rs` | answers nix: which source, when to switch, the hash |
| `http.rs` | the side nix talks to, on localhost only. web pages can't use it through a browser |
| `nix/module.nix` | the service without privileges, the firewall, the extra substituter, and for unsafe mode the key in nix.conf |

## tests

| test | what it shows |
|---|---|
| `lan` | two VMs, only `enable = true`: bob installs from alice while the main cache can't deliver a byte, and also while it is down. alice's own builds stay invisible |
| `broken` | alice's copies are altered: bob ends up with the genuine ones, or with nothing. irohix is dead: nix works |
| `phrase` | another phrase or none: sees nothing, gets nothing |
| `unsafe` | bob turns it on in a running system and gets alice's own build, checked by nix. with the key of another phrase nix refuses it. carol, without unsafe mode, sees nothing. alice dies in the middle: bob builds it himself |
| `slow` | own builds over 2 Mbit with a long queue: the later ones wait there for 10 s. bob gets all of them and builds none himself |
| `peers` | the closest peer is asked first. it gets slow or dies: the next one continues. the main cache is faster: taken from there |
| `internet` | two homes behind two NAT routers with only the phrase in common, own relay and directory. direct connection, and no packages through the relay |
| `src/tests.rs` | a peer that lies: altered, cut off, endless, garbage, stalling, forged records, absurd lists, no proof. unsafe mode on one side only, and two different builds of one path. a friend who is slow, silent for a while, or asleep |

## left out on purpose

- **big public swarms.** everybody connects to everybody.
- **a trust level per machine.** in unsafe mode every member can do everything on the others.
- dashboards, trackers, reputation scores.

## known limits

- nix remembers a "no" for an hour. if bob asked before alice had the package, he won't ask again until then.
- the directory record holds 12 members. in larger swarms the newest are in it, and everybody still meets them.
- LAN discovery is ipv4 only.
- nix asks a cache without a `Priority` before irohix, some small self-hosted ones are like that.
- a machine sends 32 packages at a time, to everybody together. whoever asks for one more hears "don't have it", and
  an own build is then built again. nix asks for 16 at most, so that takes three machines asking the same one.
- the few old packages that cache.nixos.org has as xz can only come from a peer, or through nix itself.
- a peer with another architecture has little to offer: an x86 path is no use to an arm machine.
