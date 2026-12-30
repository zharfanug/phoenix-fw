# Builds the disk of the appliance as qcow2, inside a small VM (needs KVM).
{ lib, vmTools, runCommand, closureInfo, qemu-utils, btrfs-progs, dosfstools, gptfdisk, util-linux, nix, nixos, sizeGiB ? 16 }:
let
  system = nixos.config.system.build.toplevel;
  closure = closureInfo { rootPaths = [ system ]; };
  mounts = lib.filterAttrs (_: f: f.fsType == "btrfs") nixos.config.fileSystems;
  subvol = f: lib.removePrefix "subvol=" (lib.findFirst (lib.hasPrefix "subvol=") "" f.options);
  # Parents before children.
  ordered = lib.sort (a: b: a.path < b.path) (lib.mapAttrsToList (path: f: { inherit path; vol = subvol f; }) mounts);
in
vmTools.runInLinuxVM (runCommand "phoenix-fw-image"
{
  nativeBuildInputs = [ btrfs-progs dosfstools gptfdisk util-linux nix nixos.config.system.build.nixos-install ];
  memSize = 3072;
  passthru = { inherit sizeGiB; };
  preVM = ''
    mkdir -p $out
    diskImage=$out/phoenix-fw.qcow2
    ${qemu-utils}/bin/qemu-img create -q -f qcow2 $diskImage ${toString sizeGiB}G
  '';
  postVM = ''
    ${qemu-utils}/bin/qemu-img convert -c -O qcow2 $diskImage $out/small
    mv $out/small $diskImage
  '';
} ''
  sgdisk -n1:1M:+1G -t1:ef00 -c1:esp -n2:0:0 -t2:8300 -c2:phoenix /dev/vda
  partx -u /dev/vda || true
  mkfs.vfat -F32 -n EFI /dev/vda1
  mkfs.btrfs -q -L phoenix /dev/vda2
  mkdir -p /pool /mnt
  mount /dev/vda2 /pool
  ${lib.concatMapStrings (m: "btrfs -q subvolume create /pool/${m.vol}\n") ordered}
  umount /pool
  ${lib.concatMapStrings (m: "mkdir -p /mnt${m.path}; mount -o noatime,subvol=${m.vol} /dev/vda2 /mnt${m.path}\n") ordered}
  mkdir -p /mnt/boot /mnt/tmp
  mount /dev/vda1 /mnt/boot

  export HOME=/tmp NIX_STATE_DIR=/tmp/nix-state
  nix-store --load-db < ${closure}/registration
  nixos-install --root /mnt --system ${system} --no-root-passwd --no-channel-copy --substituters ""
  rm -f /mnt/etc/machine-id
  umount -R /mnt
'')
