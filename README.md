# irohix

a nixos module. turn it on, and your nixos machines hand each other store paths directly, over
[iroh](https://iroh.computer). peers only move bytes: **cache.nixos.org decides what is genuine**. what it does
not have, like your own builds, stays private, unless you turn on [unsafe mode](#unsafe-mode).

## setup

```nix
{
  inputs.irohix.url = "github:sophronesis/irohix";

  outputs = { nixpkgs, irohix, ... }: {
    nixosConfigurations.bob = nixpkgs.lib.nixosSystem {
      modules = [
        irohix.nixosModules.default
        { services.irohix.enable = true; }
      ];
    };
  };
}
```

same on the other machines. that's it: no ids, addresses, keys or servers. use nix as always.

this works for machines on the same LAN. give all of them the same phrase if they should also find each
other **across the internet**, or if you **share the LAN with other people**:

```nix
services.irohix.swarmFile = "/run/secrets/irohix-swarm";   # e.g. from `openssl rand -base64 18`
```

or `services.irohix.swarm = "...";` if you don't mind the phrase being readable in the nix store.

```
bob$ irohix status
id          961101167d
swarm       private
main cache  ok, 24.3 MB/s
sharing     5120 paths
peers       1

d3e5ec0990  direct 192.168.1.20:4764
  ping 8.8 ms, speed 15.0 MB/s, has 8097 paths, got 65.2 MB, sent 0.0 MB
```

## unsafe mode

shares **everything** in the store, also what cache.nixos.org never saw: your own builds, and paths from other
caches. it only does something between two machines that both have it on. the others see nothing of it.

```nix
services.irohix = {
  enable = true;
  unsafe = true;
  swarmFile = "/etc/irohix-swarm";   # same phrase on all machines, at least 20 characters
};
```

make that file once with `umask 077; openssl rand -base64 18 > /etc/irohix-swarm` and copy it to the others, or
use agenix or sops-nix. after a change: `systemctl restart irohix irohix-trust`.

why it is called unsafe: cache.nixos.org can't vouch for these paths, so your machines vouch for each other. they
sign them with a key made from the phrase, and the module tells nix to trust that key. so

- **whoever knows the phrase can run code as root on every machine in unsafe mode.** treat it like a root password.
  that is why it can't be in the configuration itself, and why there is no unsafe mode without a phrase
- the machines can do that to each other as well: if one of them is hacked, all of them are
- irohix has the key too. so unlike without unsafe mode, a bug in it could be enough
- whoever has the phrase can also read everything in your store, if they know the hash in its name. that includes
  secrets that ended up in there

nix still checks every signature, so outsiders get nowhere. and what cache.nixos.org has is still taken from there
or checked against it, as long as it can be reached.

good to know:

- nix remembers for an hour that nobody had a path. if you built something on one machine just now, and the other
  one asked for it before: `nixos-rebuild switch --option narinfo-cache-negative-ttl 0`
- tiny things like config files are marked in nixpkgs as "always build this here", so nix does not ask for them.
  `nix.settings.always-allow-substitutes = true` changes that, but it is rarely faster
- build recipes (`.drv` files) are not shared, every machine makes them itself

## when it helps

the machines have to be on the same nixpkgs revision, or close to it. otherwise nearly every store path has
another hash, own builds included, and there is nothing to share. if they are, it helps when

- they are connected by cable, or your internet is slower than your LAN
- you pay for traffic, or cache.nixos.org is down: everything a peer has can still be installed
- you build things yourself: in unsafe mode only the first machine has to

it does **not** help when cache.nixos.org is faster than your other machines, which is common on wifi. irohix
measures both and takes the faster one, also in the middle of a package. a slow peer can cost a second or two at
the start of an install, until that is measured.

## is it safe

without unsafe mode:

| what could go wrong | what stops it |
|---|---|
| a peer sends altered files | every path has a hash signed by cache.nixos.org. irohix checks it, then nix checks it again |
| irohix itself is buggy or hacked | nix does not trust it. it gets no key and no privileges, wrong paths are refused on import |
| your own builds or secrets leak | only paths with a valid cache.nixos.org signature are offered. for everything else irohix says "don't have it" |
| strangers join | with a phrase, both sides prove that they know it before anything else is said |
| irohix breaks nix | it is one more cache, not a replacement. if it is down, nix goes on without it |

## who sees what

- **without a phrase**: every irohix on your LAN sees which public packages you have, versions included.
  nothing leaves the LAN. fine at home, use a phrase on a laptop
- **with a phrase**: only machines with the same phrase. they meet through the public servers of
  [n0](https://n0.computer), who make iroh. n0 can see the ip addresses of your machines and that they belong
  together. not the phrase, and not what you share. packages go directly from machine to machine. irohix also
  asks your router to open a port (upnp)
- **in both cases** irohix calls out a fixed id on every network the machine joins, like syncthing or kde
  connect do. with it, others there could recognize the machine again
- to leave n0 out, run your own `iroh-relay` and `iroh-dns-server` and set `relay` and `directory`

## options

all under `services.irohix`.

| option | default | |
|---|---|---|
| `enable` | `false` | |
| `swarm`, `swarmFile` | none | the phrase, or a file with it. at least 12 characters |
| `unsafe` | `false` | [share everything](#unsafe-mode) with machines that have this on too. needs a `swarmFile` |
| `openFirewall` | `true` | udp 4764 and 4765 |
| `port` | `4764` | udp for peers, tcp on localhost for nix. with another one: `irohix --port N status` |
| `priority` | `5` | nix asks caches with a low number first. cache.nixos.org has 40 |
| `allowRelay` | `false` | send packages through a relay if there is no direct connection. only do that with your own |
| `relay`, `directory` | n0's | urls of your own servers |
| `cache.url`, `cache.publicKey` | cache.nixos.org | the cache that decides what is genuine |

## limits

- it only shares what cache.nixos.org signed. for the rest there is unsafe mode
- finding machines on the LAN needs ipv4, and they have to be in the same network segment
- nix remembers a "don't have it" for an hour
- everybody connects to everybody. made for a handful of machines, not for hundreds

how it works inside: [docs/design.md](docs/design.md).

## hacking

```bash
nix develop -c cargo test
nix flake check                                # everything, needs kvm
nix build -L .#checks.x86_64-linux.internet    # one vm test: lan, broken, phrase, unsafe, slow, peers, internet
```

## see also

[peerix](https://github.com/sophronesis/peerix) is the older project with the same goal, in python, started by
[cid-chan](https://github.com/cid-chan/peerix). irohix was written from scratch and shares no code with it.

MIT.
