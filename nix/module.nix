{
  config,
  lib,
  pkgs,
  utils,
  ...
}:

let
  cfg = config.services.irohix;
  inherit (lib) mkOption types;
  beaconPort = 4765;
  private = cfg.swarm != null || cfg.swarmFile != null;

  # what neither of the services below needs
  sandbox = {
    CapabilityBoundingSet = "";
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    PrivateDevices = true;
    PrivateUsers = true;
    ProcSubset = "pid";
    ProtectClock = true;
    ProtectControlGroups = true;
    ProtectHome = true;
    ProtectHostname = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectProc = "invisible";
    RestrictNamespaces = true;
    RestrictRealtime = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = [
      "@system-service"
      "~@privileged"
    ];
  };
in
{
  options.services.irohix = {
    enable = lib.mkEnableOption "irohix, which gets store paths from your other NixOS machines and checks them against cache.nixos.org";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalMD "irohix from the same source as this module";
      description = "The irohix package to use.";
    };

    swarm = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "purple tractors sing at midnight";
      description = ''
        A phrase of at least 12 characters that only your machines know. Machines with the same
        phrase find each other, on the LAN and across the internet, and share with nobody else.

        Without a phrase irohix never leaves the LAN, and shares with every irohix on it that has
        no phrase either. They can see which public packages this machine has.

        The phrase ends up readable for every user of this machine, and in your configuration's git
        history. Use {option}`services.irohix.swarmFile` to avoid that.
      '';
    };

    swarmFile = mkOption {
      type = types.nullOr types.externalPath;
      default = null;
      example = "/run/secrets/irohix-swarm";
      description = "File with the phrase, instead of {option}`services.irohix.swarm`.";
    };

    unsafe = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Share everything with the other machines of the swarm that have this on as well: own builds,
        and paths from other caches. cache.nixos.org knows nothing about those, so the machines vouch
        for each other, with a key made from the phrase that nix is told to trust.

        That makes the phrase as powerful as the root password: whoever knows it can run anything on
        all of these machines, and each of them can on the others. So it needs at least 20
        characters, and has to come from {option}`services.irohix.swarmFile`.
      '';
    };

    openFirewall = mkOption {
      type = types.bool;
      default = true;
      description = "Let other machines in: UDP ${toString beaconPort} and {option}`services.irohix.port`.";
    };

    port = mkOption {
      type = types.port;
      default = 4764;
      description = "UDP port for other machines, and TCP port on localhost for nix.";
    };

    priority = mkOption {
      type = types.ints.unsigned;
      default = 5;
      description = "Nix asks the substituter with the lowest number first. cache.nixos.org has 40.";
    };

    allowRelay = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Move packages through a relay server if two machines can't get a direct connection. The
        public relays are slow and paid for by somebody else, so only do this with your own
        {option}`services.irohix.relay`.
      '';
    };

    relay = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://relay.example.org";
      description = "Your own iroh relay, which introduces machines to each other, instead of the public ones.";
    };

    directory = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://dns.example.org/pkarr";
      description = "Your own iroh-dns-server, through which machines find each other, instead of the public one.";
    };

    cache = {
      url = mkOption {
        type = types.str;
        default = "https://cache.nixos.org";
        description = "The binary cache that decides what is genuine.";
      };
      publicKey = mkOption {
        type = types.str;
        default = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";
        description = ''
          Its key. Only paths signed with this key are ever shared or accepted, unless
          {option}`services.irohix.unsafe` is on.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.swarm == null || cfg.swarmFile == null;
        message = "services.irohix: set either swarm or swarmFile, not both.";
      }
      {
        assertion = cfg.swarm == null || lib.stringLength cfg.swarm >= 12;
        message = "services.irohix.swarm: use at least 12 characters.";
      }
      {
        assertion = cfg.unsafe -> cfg.swarmFile != null;
        message = "services.irohix.unsafe: needs the phrase in a swarmFile. Whoever knows it can run code as root here, and everybody can read the `swarm` option in the nix store.";
      }
    ];

    # in addition to the caches that are already there, and without any extra trust: nix still
    # wants a signature from one of nix.settings.trusted-public-keys on every path
    nix.settings.extra-substituters = [ "http://127.0.0.1:${toString cfg.port}" ];

    networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall [
      cfg.port
      beaconPort
    ];

    # for `irohix status`
    environment.systemPackages = [ cfg.package ];

    systemd.services.irohix = {
      description = "Get nix store paths from other machines";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = sandbox // {
        Type = "notify";
        ExecStart =
          utils.escapeSystemdExecArgs (
            [
              (lib.getExe cfg.package)
              "--port=${toString cfg.port}"
              "daemon"
              "--beacon-port=${toString beaconPort}"
              "--priority=${toString cfg.priority}"
              "--cache-url=${cfg.cache.url}"
              "--cache-key=${cfg.cache.publicKey}"
            ]
            ++ lib.optional cfg.unsafe "--unsafe"
            ++ lib.optional cfg.allowRelay "--allow-relay"
            ++ lib.optional (cfg.relay != null) "--relay=${cfg.relay}"
            ++ lib.optional (cfg.directory != null) "--directory=${cfg.directory}"
          )
          # %d is where systemd puts the credential
          + lib.optionalString private " --swarm-file=%d/swarm";
        LoadCredential = lib.mkIf private [
          "swarm:${if cfg.swarmFile != null then cfg.swarmFile else pkgs.writeText "irohix-swarm" cfg.swarm}"
        ];
        StateDirectory = "irohix";
        StateDirectoryMode = "0700";
        Restart = "always";
        RestartSec = 5;

        # stay out of the way of real work
        Nice = 10;
        CPUWeight = 20;
        IOWeight = 20;

        # may read the nix store and talk to the network, nothing else
        DynamicUser = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
          "AF_UNIX"
        ];
        UMask = "0077";
      };
    };

    # unsafe mode: nix has to accept what the other machines signed. their key is made from the
    # phrase, and that is only known on the running machine, not while its configuration is built
    nix.extraOptions = lib.mkIf cfg.unsafe (lib.mkAfter "!include /run/irohix-trust/nix.conf");

    systemd.services.irohix-trust = lib.mkIf cfg.unsafe {
      description = "Make nix trust the other machines of the irohix swarm";
      wantedBy = [
        "multi-user.target"
        "nix-daemon.service"
      ];
      before = [ "nix-daemon.service" ];
      script = ''
        key=$(${lib.getExe cfg.package} public-key --swarm-file "$CREDENTIALS_DIRECTORY/swarm")
        echo "extra-trusted-public-keys = $key" > /run/irohix-trust/nix.conf
        # it only reads that when it starts. builds go on meanwhile
        systemctl --no-block try-restart nix-daemon.service || true
      '';
      serviceConfig = sandbox // {
        Type = "oneshot";
        RemainAfterExit = true;
        # the phrase may not be there yet
        Restart = "on-failure";
        RestartSec = 5;
        LoadCredential = [ "swarm:${toString cfg.swarmFile}" ];
        RuntimeDirectory = "irohix-trust";
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" ];
      };
    };
  };
}
