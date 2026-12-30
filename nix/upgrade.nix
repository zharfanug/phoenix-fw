# The system as an upgrade file, still without signature: see sign.sh.
{ runCommand, closureInfo, nix, zstd, nixos }:
let
  system = nixos.config.system.build.toplevel;
  closure = closureInfo { rootPaths = [ system ]; };
in
runCommand "phoenix-fw-upgrade" { nativeBuildInputs = [ nix zstd ]; } ''
  mkdir $out
  export HOME=$TMPDIR NIX_STATE_DIR=$TMPDIR/state NIX_LOG_DIR=$TMPDIR/log NIX_REMOTE=local
  nix-store --load-db < ${closure}/registration
  nix-store --export $(cat ${closure}/store-paths) | zstd -q -T0 -9 -o $out/system
  printf '{"version":"%s","system":"%s","size":%s,"sha256":"%s"}\n' ${nixos.config.services.phoenix.version} ${system} \
    "$(stat -c %s $out/system)" "$(sha256sum < $out/system | cut -d' ' -f1)" > $out/manifest
''
