# VM tests. Every machine here only turns irohix on, like a user would. The sandbox has no
# internet, so a VM named "cache" stands in for cache.nixos.org, with its own key.
{
  pkgs,
  irohix ? pkgs.callPackage ./package.nix { },
}:

let
  inherit (pkgs) lib;

  # only used in here
  mainCacheSecret = pkgs.writeText "secret" "main-cache-1:zt5z9FtUfugfqaB2EqSA/sWA1uF0gfOUYS4/b8bCi7DglmHeAn034vxMMVoPGusSAhKmHllXaBd5VWOXn/snzw==";
  mainCachePublic = "main-cache-1:4JZh3gJ9N+L8TDFaDxrrEgISph5ZV2gXeVVjl5/7J88=";

  # packages of the main cache
  library = pkgs.writeText "library" "a library";
  app = pkgs.writeShellScriptBin "app" "cat ${library}";
  other = pkgs.writeText "other" "something else";
  big = pkgs.runCommand "big" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    head -c 150000000 /dev/zero | openssl enc -aes-128-ctr -K 00 -iv 00 > $out
  '';
  packages = [
    app
    other
    big
  ];

  base = {
    virtualisation.memorySize = 768;
    virtualisation.cores = 2;
    nix.enable = true; # tests turn it off by default
    environment.systemPackages = [ pkgs.jq ];
  };

  cache = {
    imports = [ base ];
    virtualisation.additionalPaths = packages;
    networking.firewall.allowedTCPPorts = [ 80 ];
    services.nginx = {
      enable = true;
      virtualHosts.cache.root = "/srv";
    };
    systemd.services.fill-cache = {
      wantedBy = [ "multi-user.target" ];
      before = [ "nginx.service" ];
      path = [ pkgs.nix ];
      environment.HOME = "/root";
      serviceConfig.Type = "oneshot";
      serviceConfig.RemainAfterExit = true;
      script = ''
        nix --extra-experimental-features nix-command copy --no-check-sigs \
          --to "file:///srv?secret-key=${mainCacheSecret}&compression=none" ${toString packages}
        # same as cache.nixos.org
        printf 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n' > /srv/nix-cache-info
      '';
    };
  };

  # an ordinary NixOS machine that uses the main cache
  machine = {
    imports = [ base ];
    nix.settings = {
      substituters = lib.mkForce [ "http://cache" ];
      trusted-public-keys = lib.mkForce [ mainCachePublic ];
      experimental-features = [ "nix-command" ];
      connect-timeout = 2;
    };
  };

  # ... with irohix turned on
  member = {
    imports = [
      machine
      ./module.nix
    ];
    services.irohix = {
      enable = true;
      package = irohix;
      cache.url = "http://cache";
      cache.publicKey = mainCachePublic;
    };
  };

  # one of several that share a phrase, from a file
  friend = {
    imports = [ member ];
    virtualisation.additionalPaths = [ pkgs.coreutils ]; # for own builds
    environment.etc.phrase.text = "purple tractors sing at midnight"; # a real one is a secret
    services.irohix.swarmFile = "/etc/phrase";
  };

  # python helpers for all tests
  prelude = ''
    import re
    import time

    def ready(*machines):
        for m in machines:
            m.wait_for_unit("irohix.service")

    def install(machine, path):
        return machine.succeed(f"nix-store --realise {path} 2>&1")

    def ident(machine):
        return machine.succeed("irohix status").split()[1]

    def peers(machine):
        return int(re.search(r"peers +(\d+)", machine.succeed("irohix status"))[1])

    def pause(seconds):
        time.sleep(seconds)

    def sees(machine, other, paths=3):
        """machine is connected to other and knows what it has. 3 paths: app, library and big"""
        try:
            machine.wait_until_succeeds(
                f"irohix status | grep -A1 '^{ident(other)}' | grep 'has {paths} paths'", timeout=60)
        except Exception:
            for m in machine, other:
                print(m.succeed("irohix status; ip addr"), journal(m))
            raise

    def journal(machine):
        return machine.succeed("journalctl -u irohix -o cat --no-pager")

    def narinfo(path):
        return "http://127.0.0.1:4764/" + path.removeprefix("/nix/store/")[:32] + ".narinfo"

    def offers(machine, path):
        machine.wait_until_succeeds(f"curl -sf {narinfo(path)}", timeout=60)
  '';

  # a slower network. deleting the old rule also drops the packets still waiting in it
  delayed =
    ms: rate:
    "tc qdisc del dev eth1 root 2>/dev/null || true; tc qdisc add dev eth1 root netem delay ${toString ms}ms rate ${rate} limit 1000";

  test =
    name: nodes: script:
    pkgs.testers.runNixOSTest {
      name = "irohix-${name}";
      inherit nodes;
      skipTypeCheck = true;
      testScript = ''
        ${prelude}
        ${script}
      '';
    };
in
{
  # two machines, nothing but `enable = true`
  lan =
    test "lan"
      {
        inherit cache;
        alice = member;
        bob = member;
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob)

        with subtest("alice installs from the main cache as usual"):
            install(alice, "${app}")
            install(alice, "${big}")
            sees(bob, alice)

        with subtest("bob gets it from alice"):
            # the main cache still knows the hashes, but can't deliver a single byte
            cache.succeed("rm -r /srv/nar")
            install(bob, "${app}")
            assert bob.succeed("${app}/bin/app") == "a library"
            bob.succeed("nix store verify ${app} ${library}")
            install(bob, "${big}")
            print(journal(bob))
            assert f"from {ident(alice)}" in journal(bob)

        with subtest("nobody has it: irohix says no at once"):
            code = bob.succeed("curl -s -o /dev/null -w '%{http_code}' " + narinfo("${other}"))
            assert code == "404", code
            bob.fail("nix-store --realise ${other}")

        with subtest("what alice built herself stays private"):
            mine = alice.succeed("echo secret > mine; nix-store --add mine").strip()
            pause(6)  # alice looks for new paths every 3 s
            bob.succeed(f"test $(curl -s -o /dev/null -w '%{{http_code}}' {narinfo(mine)}) = 404")
            alice.fail("journalctl -u irohix | grep -i mine")

        with subtest("the main cache is down: signatures are enough"):
            bob.succeed("nix-store --delete ${app} ${big}; rm -rf /root/.cache/nix")
            cache.shutdown()
            install(bob, "${app}")
            install(bob, "${big}")
            bob.succeed("nix store verify ${app} ${library} ${big}")

        print(bob.succeed("irohix status"), bob.succeed("systemd-analyze security irohix | tail -1"))
      '';

  # irohix must never make things worse
  broken =
    test "broken"
      {
        inherit cache;
        alice = member;
        bob = member;
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob)
        install(alice, "${app}")
        install(alice, "${big}")
        sees(bob, alice)

        with subtest("alice's copies are altered: bob ends up with the genuine ones"):
            alice.succeed("mount -o remount,rw,bind /nix/store")
            alice.succeed("sed -i 's/a library/a virus!!/' ${library}")
            alice.succeed("printf X | dd of=${big} bs=1 seek=140000000 conv=notrunc")
            install(bob, "${app}")
            install(bob, "${big}")
            print(journal(bob))
            assert "sent wrong content" in journal(bob)
            assert bob.succeed("${app}/bin/app") == "a library"
            bob.succeed("nix store verify ${app} ${library} ${big}")

        with subtest("only altered copies left: bob gets nothing rather than something wrong"):
            bob.succeed("nix-store --delete ${app} ${library}; rm -rf /root/.cache/nix")
            cache.succeed("mv /srv/nar /srv/away")
            bob.succeed("systemctl restart irohix")  # forgets that alice misbehaved
            sees(bob, alice)
            bob.fail("nix-store --realise ${library}")
            assert "sent wrong content" in bob.succeed("journalctl -u irohix -o cat | tail -3")

        with subtest("irohix is dead: nix works without it"):
            bob.succeed("systemctl stop irohix")
            cache.succeed("mv /srv/away /srv/nar")
            install(bob, "${app}")
            install(bob, "${other}")
      '';

  # who may join
  phrase =
    let
      private = phrase: {
        imports = [ member ];
        services.irohix.swarm = phrase;
      };
    in
    test "phrase"
      {
        inherit cache;
        alice = private "purple tractors sing at midnight";
        bob = private "purple tractors sing at midnight";
        carol = private "green tractors sing at midnight";
        dave = member;
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob, carol, dave)
        install(alice, "${app}")

        with subtest("same phrase"):
            sees(bob, alice, paths=2)
            cache.succeed("rm -r /srv/nar")
            install(bob, "${app}")

        with subtest("another phrase, or none"):
            pause(10)
            for stranger in carol, dave:
                assert peers(stranger) == 0
                stranger.fail("nix-store --realise ${app}")

        with subtest("the phrase is not in the process list"):
            alice.fail("cat /proc/*/cmdline | grep -a [t]ractors")
      '';

  # own builds, among machines that vouch for each other
  unsafe =
    let
      # whoever builds these gets something else every time, so it shows where a copy is from
      own = pkgs.writeText "own.nix" ''
        let
          build = name: script: derivation {
            inherit name;
            system = "${pkgs.stdenv.hostPlatform.system}";
            builder = "/bin/sh";
            args = [ "-c" "read -r id < /proc/sys/kernel/random/uuid; ''${script}" ];
          };
        in
        rec {
          library = build "own-library" "echo $id > $out";
          tool = build "own-tool" "echo $id ''${library} > $out";
          big = build "own-big" "''${builtins.storePath ${pkgs.coreutils}}/bin/head -c 150000000 /dev/urandom > $out";
          late = build "own-late" "echo $id > $out";
        }
      '';
    in
    test "unsafe"
      {
        inherit cache;
        alice = {
          imports = [ friend ];
          services.irohix.unsafe = true;
        };
        # turns it on later
        bob = {
          imports = [ friend ];
          system.switch.enable = true;
          specialisation.unsafe.configuration.services.irohix.unsafe = true;
        };
        carol = friend;
      }
      ''
        def build(machine, name, options=""):
            return machine.succeed(f"nix-build --no-out-link ${own} -A {name} {options}").strip()

        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob, carol)
        install(alice, "${app}")
        tool = build(alice, "tool")
        made = alice.succeed(f"cat {tool}")
        library = made.split()[1]

        with subtest("bob turns it on and gets what alice built"):
            bob.succeed("systemctl start nix-daemon")
            bob.succeed("/run/current-system/specialisation/unsafe/bin/switch-to-configuration test >&2")
            offers(bob, tool)
            print(bob.succeed("irohix status"))
            assert build(bob, "tool") == tool
            assert bob.succeed(f"cat {tool}") == made
            bob.succeed(f"cmp {library} <(echo {alice.succeed(f'cat {library}')})")

        with subtest("nix still wants a signature, and this one is good"):
            print(bob.succeed("cat /etc/nix/nix.conf /run/irohix-trust/nix.conf"))
            assert bob.succeed("nix config show require-sigs").strip() == "true"
            bob.succeed(f"nix store verify --recursive {tool}")
            bob.succeed(f"nix path-info --sigs {tool} | grep irohix-swarm-1:")
            bob.fail(f"nix store verify --option trusted-public-keys '${mainCachePublic}' {tool}")

        with subtest("with the key of another phrase nix builds it itself"):
            bob.succeed("rm /etc/phrase; echo green tractors sing at midnight > /etc/phrase")
            bob.succeed("systemctl restart irohix-trust")
            bob.succeed(f"nix-store --delete {tool} {library}")
            assert build(bob, "tool", "--store daemon") == tool
            assert bob.succeed(f"cat {tool}") != made

        with subtest("the phrase shows up late: the running nix daemon gets the key anyway"):
            bob.succeed("rm /etc/phrase; systemctl restart irohix-trust || true")
            bob.succeed("echo purple tractors sing at midnight > /etc/phrase")
            bob.wait_until_succeeds("systemctl is-active irohix-trust", timeout=30)
            pause(2)
            bob.succeed(f"nix-store --delete {tool} {library}")
            assert build(bob, "tool", "--store daemon") == tool
            assert bob.succeed(f"cat {tool}") == made

        with subtest("official packages come with the main cache's signature as always"):
            cache.succeed("mv /srv/nar /srv/away")
            install(bob, "${app}")
            bob.succeed("nix path-info --sigs ${app} | grep main-cache-1:")
            assert f"got {'${app}'.split('/')[-1]} " in journal(bob)

        with subtest("carol is not in unsafe mode: she sees nothing of that, and nobody sees hers"):
            sees(carol, alice, paths=2)
            carol.fail(f"curl -sf {narinfo(tool)}")
            carol.fail("grep irohix-trust /etc/nix/nix.conf")
            assert build(carol, "tool") == tool
            assert carol.succeed(f"cat {tool}") != made
            late = build(carol, "late")
            pause(6)
            alice.fail(f"curl -sf {narinfo(late)}")
            print(alice.succeed("irohix status"))
            assert "not in unsafe mode" in alice.succeed("irohix status")

        with subtest("bob asked too early: nix remembers the no, but can be told to ask again"):
            bob.fail(f"nix path-info --store http://127.0.0.1:4764 {late}")
            assert build(alice, "late") == late
            offers(bob, late)
            plan = "nix-build --dry-run ${own} -A late 2>&1"
            assert "will be built" in bob.succeed(plan)
            assert "will be fetched" in bob.succeed(plan + " --option narinfo-cache-negative-ttl 0")

        with subtest("alice disappears in the middle: bob builds it himself"):
            big = build(alice, "big")
            offers(bob, big)
            alice.succeed("${delayed 1 "200mbit"}")
            bob.succeed("(nix-build --no-out-link ${own} -A big && echo built || echo failed) > output 2>&1 & sleep 3")
            alice.crash()
            bob.wait_until_succeeds("grep -xE 'built|failed' output", timeout=60)
            print(bob.succeed("cat output"), journal(bob))
            assert "nobody left who can deliver it" in journal(bob)
            bob.succeed(f"grep -x built output; nix-store --check-validity {big}")
      '';

  # a slow line with a long queue, like the one of a phone: new packages wait there for many seconds
  slow =
    let
      trusting = {
        imports = [ friend ];
        services.irohix.unsafe = true;
      };
      # different ones on every machine. nix starts with the big ones, and they keep the line busy
      own = pkgs.writeText "own.nix" ''
        let
          build = name: size: derivation {
            inherit name;
            system = "${pkgs.stdenv.hostPlatform.system}";
            builder = "/bin/sh";
            args = [ "-c" "''${builtins.storePath ${pkgs.coreutils}}/bin/head -c ''${toString size} /dev/urandom > $out" ];
          };
        in
        builtins.genList (i: build "big-''${toString i}" 1000000) 4
        ++ builtins.genList (i: build "small-''${toString (10 + i)}" 120000) 20
      '';
    in
    test "slow"
      {
        inherit cache;
        alice = trusting;
        bob = trusting;
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob)
        own = alice.succeed("nix-build --no-out-link ${own}").split()
        for path in own:
            offers(bob, path)
        alice.succeed("${delayed 30 "2mbit"}")
        started = time.time()
        assert bob.succeed("nix-build --no-out-link ${own}").split() == own
        print(time.time() - started, bob.succeed("irohix status"), journal(bob))
        rebuilt = [path for path in own if bob.succeed(f"sha256sum {path}") != alice.succeed(f"sha256sum {path}")]
        assert not rebuilt, f"bob had to build {rebuilt} himself"
      '';

  # the fastest source is used, and one that dies is replaced
  peers =
    test "peers"
      {
        inherit cache;
        alice = member;
        bob = member;
        carol = member;
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        ready(alice, bob, carol)
        for m in alice, carol:
            install(m, "${app}")
            install(m, "${big}")
        cache.succeed("mv /srv/nar /srv/away")
        a, c = ident(alice), ident(carol)

        def again():
            bob.succeed("nix-store --delete ${big}; journalctl --rotate; journalctl --vacuum-time=1s")

        with subtest("the closest peer is asked first"):
            carol.succeed("${delayed 40 "50mbit"}")
            sees(bob, alice)
            sees(bob, carol)
            bob.wait_until_succeeds("irohix status | grep -E 'ping [3-9][0-9]'", timeout=60)
            install(bob, "${big}")
            print(bob.succeed("irohix status"), journal(bob))
            assert f"from {a}\n" in journal(bob)

        with subtest("the fast peer gets slow in the middle: move on to the other one"):
            again()
            carol.succeed("${delayed 2 "1gbit"}")
            alice.succeed("${delayed 2 "300mbit"}")
            bob.succeed("nix-store --realise ${big} >&2 & sleep 1.5; true")
            alice.succeed("${delayed 2 "2mbit"}")
            bob.wait_until_succeeds("nix-store --check-validity ${big}", timeout=60)
            print(journal(bob))
            assert f"from {a}, {c}\n" in journal(bob), "bob did not switch"

        with subtest("the peer dies in the middle: the other one continues"):
            again()
            alice.succeed("${delayed 1 "300mbit"}")
            carol.succeed("${delayed 60 "400mbit"}")
            bob.succeed("systemctl restart irohix")
            ready(bob)
            sees(bob, alice)
            sees(bob, carol)
            bob.succeed("nix-store --realise ${big} >&2 & sleep 1.5; true")
            alice.crash()
            bob.wait_until_succeeds("nix-store --check-validity ${big}", timeout=60)
            print(journal(bob))
            assert f"from {a}, {c}\n" in journal(bob), "carol did not take over"
            bob.succeed("nix store verify ${big}")

        with subtest("the main cache is much faster than the only peer: take it from there"):
            again()
            cache.succeed("mv /srv/away /srv/nar")
            carol.succeed("${delayed 5 "20mbit"}")  # 60 s for this package
            bob.succeed("systemctl restart irohix")
            ready(bob)
            sees(bob, carol)
            started = time.time()
            output = install(bob, "${big}")
            took = time.time() - started
            print(took, output, bob.succeed("irohix status"), journal(bob))
            assert f"from {c}, the main cache\n" in journal(bob)
            assert took < 30, took
            assert "error" not in output, "nix noticed something"

        with subtest("the only peer dies in the middle: the main cache continues"):
            again()
            carol.succeed("${delayed 1 "200mbit"}")
            bob.succeed("systemctl restart irohix")
            ready(bob)
            sees(bob, carol)
            cache.succeed("${delayed 1 "100mbit"}")
            bob.succeed("nix-store --realise ${big} > output 2>&1 & sleep 2; true")
            carol.crash()
            bob.wait_until_succeeds("nix-store --check-validity ${big}", timeout=60)
            print(bob.succeed("cat output"), journal(bob))
            assert f"from {c}, the main cache\n" in journal(bob)
            bob.fail("grep error output")
      '';

  # two homes behind two routers. the machines only have a phrase in common
  internet =
    let
      # a router like the one at home: replaces addresses, lets nothing in that nobody asked for
      router = lan: address: {
        imports = [ base ];
        virtualisation.vlans = [
          3
          lan
        ];
        networking = {
          interfaces.eth1.ipv4.addresses = lib.mkForce [
            {
              inherit address;
              prefixLength = 24;
            }
          ];
          interfaces.eth2.ipv4.addresses = lib.mkForce [
            {
              address = "10.${toString lan}.0.1";
              prefixLength = 24;
            }
          ];
          nat = {
            enable = true;
            externalInterface = "eth1";
            internalInterfaces = [ "eth2" ];
          };
        };
      };
      home = lan: {
        imports = [ member ];
        virtualisation.vlans = [ lan ];
        networking.interfaces.eth1.ipv4 = {
          addresses = lib.mkForce [
            {
              address = "10.${toString lan}.0.2";
              prefixLength = 24;
            }
          ];
          routes = [
            {
              address = "203.0.113.0";
              prefixLength = 24;
              via = "10.${toString lan}.0.1";
            }
          ];
        };
        networking.hosts."203.0.113.10" = [
          "cache"
          certs.domain
        ];
        security.pki.certificateFiles = [ certs.ca.cert ];
        services.irohix = {
          swarm = "purple tractors sing at midnight";
          relay = "https://${certs.domain}";
          directory = "http://cache:8080/pkarr";
        };
      };
      certs = import "${pkgs.path}/nixos/tests/common/acme/server/snakeoil-certs.nix";
      toml = pkgs.formats.toml { };
    in
    test "internet"
      {
        routerA = router 1 "203.0.113.1";
        routerB = router 2 "203.0.113.2";
        alice = home 1;
        bob = home 2;

        # the main cache, plus what n0 runs for everybody: a relay and the directory
        cache = {
          imports = [ cache ];
          virtualisation.vlans = [ 3 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce [
            {
              address = "203.0.113.10";
              prefixLength = 24;
            }
          ];
          networking.firewall.enable = false;
          systemd.services.relay = {
            wantedBy = [ "multi-user.target" ];
            serviceConfig.ExecStart = "${pkgs.iroh-relay}/bin/iroh-relay --config-path ${
              toml.generate "relay.toml" {
                http_bind_addr = "[::]:3340";
                enable_quic_addr_discovery = true;
                enable_metrics = false;
                tls = {
                  https_bind_addr = "[::]:443";
                  hostname = certs.domain;
                  cert_mode = "Manual";
                  manual_cert_path = certs.${certs.domain}.cert;
                  manual_key_path = certs.${certs.domain}.key;
                };
              }
            }";
          };
          systemd.services.directory = {
            wantedBy = [ "multi-user.target" ];
            environment.IROH_DNS_DATA_DIR = "/var/lib/directory";
            serviceConfig.StateDirectory = "directory";
            serviceConfig.ExecStart = "${pkgs.iroh-dns-server}/bin/iroh-dns-server --config ${
              toml.generate "directory.toml" {
                pkarr_put_rate_limit = "disabled";
                http = {
                  port = 8080;
                  bind_addr = "0.0.0.0";
                };
                dns = {
                  port = 5300;
                  bind_addr = "127.0.0.1";
                  default_soa = "ns.test hostmaster.test 0 10800 3600 604800 3600";
                  default_ttl = 900;
                  origins = [
                    "test."
                    "."
                  ];
                };
                mainline.enabled = false;
                metrics.disabled = true;
              }
            }";
          };
        };
      }
      ''
        start_all()
        cache.wait_for_unit("nginx.service")
        cache.wait_for_open_port(443, timeout=30)
        cache.wait_for_open_port(8080, timeout=30)
        for m in routerA, routerB:
            m.wait_for_unit("multi-user.target")
        ready(alice, bob)
        bob.fail("ping -c1 -W1 10.1.0.2")  # no way to reach alice's address
        install(alice, "${app}")
        install(alice, "${big}")

        with subtest("they find each other and get a direct connection"):
            sees(bob, alice)
            bob.wait_until_succeeds("irohix status | grep 'direct 203.0.113.1:'", timeout=30)
            print(bob.succeed("irohix status"))

        with subtest("bob gets packages from alice"):
            cache.succeed("rm -r /srv/nar")
            install(bob, "${app}")
            install(bob, "${big}")
            print(journal(bob))
            assert f"from {ident(alice)}\n" in journal(bob)

        with subtest("only the relay is left: packages don't go through it"):
            routerA.succeed("iptables -I FORWARD -p udp ! -d 203.0.113.10 -o eth1 -j DROP")
            alice.succeed("systemctl restart irohix")
            bob.succeed("systemctl restart irohix; nix-store --delete ${big}; rm -rf /root/.cache/nix")
            ready(alice, bob)
            bob.wait_until_succeeds("irohix status | grep 'relay only'", timeout=60)
            print(bob.succeed("irohix status"))
            code = bob.succeed("curl -s -o /dev/null -w '%{http_code}' " + narinfo("${big}"))
            assert code == "404", code
      '';
}
