# Disks, boot and hypervisor support of the shipped VM.
#
# One Btrfs pool, so mounts share free space and the file system can grow and
# shrink while running. No compression.
{ lib, modulesPath, ... }:
let
  subvolume = name: options: {
    device = "/dev/disk/by-label/phoenix";
    fsType = "btrfs";
    options = [ "subvol=${name}" "noatime" ] ++ options;
  };
  data = [ "nodev" "nosuid" ];
  noexec = data ++ [ "noexec" ];
in
{
  imports = [ "${modulesPath}/profiles/minimal.nix" ];

  fileSystems = {
    "/" = subvolume "@root" [ ] // { autoResize = true; };
    "/nix" = subvolume "@nix" [ "nodev" ];
    "/home" = subvolume "@home" data;
    "/var" = subvolume "@var" data;
    "/var/tmp" = subvolume "@var-tmp" noexec;
    "/var/log" = subvolume "@log" noexec;
    # Configuration, accounts and logs of the firewall.
    "/var/lib/phoenix" = subvolume "@phoenix" noexec;
    "/.snapshots" = subvolume "@snapshots" noexec;
    "/boot" = {
      device = "/dev/disk/by-label/EFI";
      fsType = "vfat";
      options = [ "umask=0077" ];
    };
  };
  boot.tmp = { useTmpfs = true; tmpfsSize = "25%"; };
  zramSwap.enable = true;

  boot.growPartition = true;
  boot.loader = {
    timeout = 3;
    systemd-boot = { enable = true; configurationLimit = 4; editor = false; };
  };
  boot.initrd.availableKernelModules = [ "ahci" "sd_mod" "sr_mod" "vmw_pvscsi" "virtio_pci" "virtio_scsi" "virtio_blk" ];
  boot.kernelParams = [ "console=ttyS0" "console=tty0" ];

  virtualisation.vmware.guest = { enable = true; headless = true; };
  services.qemuGuest.enable = true;

  nix.channel.enable = false;
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  security.sudo.execWheelOnly = true;
}
