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
    systemd-boot = {
      enable = true;
      configurationLimit = 4;
      editor = false;
      # A new release gets one try. If it does not work, the old one starts.
      bootCounting = { enable = true; tries = 1; };
    };
  };
  boot.initrd.availableKernelModules = [ "ahci" "sd_mod" "sr_mod" "vmw_pvscsi" "virtio_pci" "virtio_scsi" "virtio_blk" ];
  boot.kernelParams = [ "console=ttyS0" "console=tty0" "panic=10" ];

  # Decides whether a release on trial works. Runs only then.
  systemd.services.phoenix-healthy = {
    description = "Wait until the firewall works";
    requiredBy = [ "boot-complete.target" ];
    before = [ "boot-complete.target" ];
    onFailure = [ "phoenix-return.service" ];
    serviceConfig = { Type = "oneshot"; RemainAfterExit = true; TimeoutStartSec = lib.mkDefault 180; };
    script = "until [ -e /run/phoenix/ready ]; do sleep 1; done";
  };
  systemd.services.phoenix-return = {
    description = "Restart with the release before a failed upgrade";
    serviceConfig.Type = "oneshot";
    # Only for the release on trial, so two broken ones cannot take turns.
    script = ''
      if grep -qF "\"$(readlink -f /run/booted-system)\"" /var/lib/phoenix/upgrade.json; then systemctl reboot; fi
    '';
  };

  virtualisation.vmware.guest = { enable = true; headless = true; };
  services.qemuGuest.enable = true;

  nix.channel.enable = false;
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  security.sudo.execWheelOnly = true;
}
