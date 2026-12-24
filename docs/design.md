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

the last piece is held back until the hash of everything is right. if it is not, irohix cuts the connection,
ignores that peer for 10 minutes, and nix takes cache.nixos.org.

## the one check

everything rests on `NarInfo::check` in `src/narinfo.rs`. a record only becomes a `Signed` if the pinned key
signed it, and the rest of the program only works with `Signed`. so it does not matter who handed the record
over: cache.nixos.org, our own database or a peer. what the signature does not cover is dropped from a peer's
record. the list of paths we offer goes through the same check, which is why own builds stay invisible.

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

alpn `irohix/1`, numbers big endian.

| stream | sent | answer |
|---|---|---|
| first one, by the dialer | run number, proof | run number, proof |
| one each way, stays open | counts, short hashes added, removed | - |
| one per question | `r`, store hash | 1, signed record |
| one per question | `d`, store hash, offset | 1, NAR from that offset, zstd |

no path, or too busy: a single 0. the run number changes on every start, so a restarted peer replaces its own
dead connection right away.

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
| `nix/module.nix` | the service without privileges, the firewall, the extra substituter |

## tests

| test | what it shows |
|---|---|
| `lan` | two VMs, only `enable = true`: bob installs from alice while the main cache can't deliver a byte, and also while it is down. alice's own builds stay invisible |
| `broken` | alice's copies are altered: bob ends up with the genuine ones, or with nothing. irohix is dead: nix works |
| `phrase` | another phrase or none: sees nothing, gets nothing |
| `peers` | the closest peer is asked first. it gets slow or dies: the next one continues. the main cache is faster: taken from there |
| `internet` | two homes behind two NAT routers with only the phrase in common, own relay and directory. direct connection, and no packages through the relay |
| `src/tests.rs` | a peer that lies: altered, cut off, endless, garbage, stalling, forged records, absurd lists, no proof |

## left out on purpose

- **own builds.** nobody signs those but you, so they need a second trust model.
- **big public swarms.** everybody connects to everybody.
- dashboards, trackers, reputation scores.

## known limits

- nix remembers a "no" for an hour. if bob asked before alice had the package, he won't ask again until then.
- the directory record holds 12 members. in larger swarms the newest are in it, and everybody still meets them.
- LAN discovery is ipv4 only.
- nix asks a cache without a `Priority` before irohix, some small self-hosted ones are like that.
- the few old packages that cache.nixos.org has as xz can only come from a peer, or through nix itself.
- a peer with another architecture has little to offer: an x86 path is no use to an arm machine.
