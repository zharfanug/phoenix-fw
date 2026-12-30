{ lib, rustPlatform, pkg-config, aws-lc, sqlite }:
rustPlatform.buildRustPackage {
  pname = "phoenixd";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../Cargo.toml ../Cargo.lock ../src ];
  };
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ aws-lc sqlite ];
  cargoLock.lockFile = ../Cargo.lock;
  # All tests run in tests/run.sh, which has the network tools they need.
  doCheck = false;
  meta = {
    description = "Management daemon of the Phoenix firewall";
    license = lib.licenses.agpl3Only;
    mainProgram = "phoenixd";
  };
}
