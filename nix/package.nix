{
  lib,
  rustPlatform,
  pkg-config,
  sqlite,
  zstd,
}:

rustPlatform.buildRustPackage {
  pname = "irohix";
  version = (lib.importTOML ../Cargo.toml).package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  strictDeps = true;
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    sqlite
    zstd
  ];
  env.ZSTD_SYS_USE_PKG_CONFIG = true;

  meta = {
    description = "Share nix store paths between machines over iroh, checked against cache.nixos.org";
    license = lib.licenses.mit;
    mainProgram = "irohix";
    platforms = lib.platforms.linux;
  };
}
