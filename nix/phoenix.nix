# The firewall as a NixOS module, without disks or boot loader.
#
# phoenixd owns the network, rules and service settings at run time. NixOS only
# provides the programs, the units and a closed firewall until phoenixd is up.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.phoenix;
  hardening = {
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectHome = true;
    ProtectSystem = "strict";
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectControlGroups = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    SystemCallArchitectures = "native";
  };
  # phoenixd starts these once their settings exist.
  service = { description, command, user, capabilities, writable }: {
    inherit description;
    after = [ "network.target" ];
    unitConfig.StartLimitIntervalSec = 0;
    serviceConfig = hardening // {
      ExecStart = command;
      User = user;
      Group = user;
      AmbientCapabilities = capabilities;
      CapabilityBoundingSet = capabilities;
      ReadWritePaths = writable;
      Restart = "on-failure";
      RestartSec = 2;
    };
  };
  crowdsecRules = pkgs.callPackage ./crowdsec-rules.nix { };
  # They start as root and then become the user frr.
  routing = name: description: args: {
    inherit description;
    after = [ "network.target" ];
    unitConfig.StartLimitIntervalSec = 0;
    serviceConfig = hardening // {
      ExecStart = "${pkgs.frr}/libexec/frr/${name} --vty_socket /run/phoenix-frr -z /run/phoenix-frr/zserv.api -i /run/phoenix-frr/${name}.pid -A 127.0.0.1 -P 0 ${args}";
      CapabilityBoundingSet = [ "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" "CAP_SETUID" "CAP_SETGID" "CAP_SYS_ADMIN" "CAP_CHOWN" "CAP_DAC_OVERRIDE" "CAP_FOWNER" ];
      ReadWritePaths = [ "/run/phoenix-frr" "/var/lib/frr" "/var/tmp" ];
      # Compiled patterns of its libraries.
      MemoryDenyWriteExecute = false;
      Restart = "always";
      RestartSec = 2;
    };
  };
  conntrackd = "${pkgs.conntrack-tools}/bin/conntrackd -C /run/phoenix/conntrackd.conf";
  # Missing before the first commit with this release.
  tunnels = "${pkgs.iproute2}/bin/ip -force -batch";
  # keepalived calls it with: INSTANCE, name, new state, priority.
  role = pkgs.writeShellScript "phoenix-role" ''
    exec 9> /run/phoenix/ha/lock
    ${pkgs.util-linux}/bin/flock 9
    if [ "$3" = MASTER ]; then
      echo 20 > /run/phoenix/ha/active
      ${tunnels} /run/phoenix/tunnels.up
      # Take the sessions of the other firewall over, then send ours to it.
      for step in -c -f -R -B; do ${conntrackd} $step; done
    else
      echo 0 > /run/phoenix/ha/active
      ${tunnels} /run/phoenix/tunnels.down
      # Forget old sessions soon, and ask for those of the active firewall.
      for step in -t -n; do ${conntrackd} $step; done
    fi
  '';
in
{
  options.services.phoenix = {
    package = lib.mkOption {
      type = lib.types.package;
      description = "The phoenixd package.";
    };
    web = lib.mkOption {
      type = lib.types.package;
      description = "The files of the web interface.";
    };
    version = lib.mkOption {
      type = lib.types.str;
      description = "Version of the whole system, shown to administrators.";
    };
    upgradeKeys = lib.mkOption {
      type = lib.types.path;
      description = "Ed25519 public keys that may sign upgrades, in hexadecimal, one per line.";
    };
  };

  config = {
    networking = {
      hostName = "";
      useDHCP = false;
      useNetworkd = true;
      firewall.enable = false;
      nftables.enable = false;
      resolvconf.enable = false;
    };
    environment.etc."resolv.conf".text = "nameserver 127.0.0.1\n";
    environment.etc."phoenix/version".text = "${cfg.version}\n";
    services.resolved.enable = false;
    services.timesyncd.enable = false;
    systemd.network.wait-online.enable = false;

    boot.kernelModules = [ "wireguard" "nf_conntrack" "nf_flow_table" "nfnetlink_log" "nfnetlink_queue" "nft_queue" "nf_conntrack_netlink" ];
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = true;
      "net.ipv4.conf.all.rp_filter" = 1;
      "net.ipv4.conf.default.rp_filter" = 1;
      "net.ipv4.conf.all.accept_redirects" = false;
      "net.ipv4.conf.default.accept_redirects" = false;
      "net.ipv4.conf.all.send_redirects" = false;
      "net.ipv4.conf.default.send_redirects" = false;
      "net.ipv4.conf.all.accept_source_route" = false;
      # Answer ARP only for addresses of the interface that was asked.
      "net.ipv4.conf.all.arp_ignore" = 1;
      "net.ipv4.conf.all.arp_announce" = 2;
      "net.ipv4.tcp_syncookies" = true;
      # Bytes per session, for the traffic log.
      "net.netfilter.nf_conntrack_acct" = true;
      # Leave nf_conntrack_timestamp off: conntrackd aborts on entries with it.
      "net.netfilter.nf_conntrack_max" = 262144;
      # Never adopt connections whose start was not seen.
      "net.netfilter.nf_conntrack_tcp_loose" = false;
    };

    users.groups = { kea = { }; unbound = { }; chrony = { }; frr = { }; frrvty = { }; traefik = { }; crowdsec = { }; suricata = { }; };
    users.users = {
      kea = { isSystemUser = true; group = "kea"; };
      unbound = { isSystemUser = true; group = "unbound"; };
      chrony = { isSystemUser = true; group = "chrony"; };
      traefik = { isSystemUser = true; group = "traefik"; };
      # It reads the log of Traefik.
      crowdsec = { isSystemUser = true; group = "crowdsec"; extraGroups = [ "traefik" ]; };
      suricata = { isSystemUser = true; group = "suricata"; };
      frr = { isSystemUser = true; group = "frr"; extraGroups = [ "frrvty" ]; };
      # phoenixd sets the password at first boot.
      admin = { isNormalUser = true; extraGroups = [ "wheel" ]; };
      root.hashedPassword = lib.mkDefault "!";
    };

    services.openssh = {
      enable = true;
      authorizedKeysFiles = lib.mkForce [ "/var/lib/phoenix-ssh/%u" ];
      settings = {
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        PermitRootLogin = "no";
        AllowUsers = [ "admin" ];
      };
    };

    systemd.tmpfiles.rules = [
      "d /var/lib/phoenix-ssh 0755 root root -"
      "d /run/systemd/network 0755 root root -"
      "d /run/phoenix-frr 0750 frr frrvty -"
      "d /var/lib/frr 0750 frr frr -"
      "d /var/lib/kea 0750 kea kea -"
      "d /run/phoenix-kea 0750 kea kea -"
      "d /var/lib/phoenix-traefik 0700 traefik traefik -"
      "d /var/log/phoenix-traefik 0750 traefik traefik -"
      "f /var/log/phoenix-traefik/access.log 0640 traefik traefik -"
      "d /var/lib/phoenix-crowdsec 0700 crowdsec crowdsec -"
      "d /var/lib/phoenix-suricata 0755 root root -"
      "d /var/log/phoenix-suricata 0750 suricata suricata -"
      "d /var/lib/chrony 0750 chrony chrony -"
      "d /run/phoenix-unbound 0750 unbound unbound -"
      "d /var/lib/unbound 0750 unbound unbound -"
      "C /var/lib/unbound/root.key 0640 unbound unbound - ${pkgs.dns-root-data}/root.key"
    ];

    systemd.services = {
      phoenix-closed = {
        description = "Block all traffic until the policy is loaded";
        wantedBy = [ "sysinit.target" ];
        wants = [ "network-pre.target" ];
        before = [ "network-pre.target" "sysinit.target" "shutdown.target" ];
        after = [ "systemd-modules-load.service" ];
        conflicts = [ "shutdown.target" ];
        unitConfig.DefaultDependencies = false;
        # Restarting it on an upgrade would replace the live policy.
        restartIfChanged = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe pkgs.nftables} -f ${pkgs.runCommand "closed.nft" { } "${lib.getExe cfg.package} closed-rules > $out"}";
        };
      };

      phoenixd = {
        description = "Phoenix FW management";
        wantedBy = [ "multi-user.target" ];
        requires = [ "phoenix-closed.service" ];
        after = [ "phoenix-closed.service" "systemd-networkd.service" "systemd-tmpfiles-setup.service" "vmware.service" ];
        path = with pkgs; [ conntrack-tools crowdsec curl frr gnutar gzip iproute2 kea keepalived nettools nftables nix open-vm-tools-headless shadow systemd tcpdump unbound util-linux wireguard-tools zstd ];
        environment = {
          PHOENIX_ROLE = "${role}";
          PHOENIX_WEB = "${cfg.web}";
          PHOENIX_CROWDSEC_RULES = "${crowdsecRules}";
          PHOENIX_SURICATA = "${pkgs.suricata}/etc/suricata";
          PHOENIX_UPGRADE_KEYS = "${cfg.upgradeKeys}";
          KEA_LOCKFILE_DIR = "/run/phoenix";
          KEA_PIDFILE_DIR = "/run/phoenix";
          KEA_DHCP_DATA_DIR = "/var/lib/kea";
        };
        serviceConfig = {
          ExecStart = "${lib.getExe cfg.package} serve";
          Restart = "on-failure";
          RestartSec = 5;
          StateDirectory = "phoenix";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "phoenix";
          RuntimeDirectoryMode = "0755";
          RuntimeDirectoryPreserve = true;
          UMask = "0077";
        };
      };

      phoenix-kea = lib.recursiveUpdate (service {
        description = "DHCP server";
        command = "${pkgs.kea}/bin/kea-dhcp4 -c /run/phoenix/kea-dhcp4.conf";
        user = "kea";
        capabilities = [ "CAP_NET_BIND_SERVICE" "CAP_NET_RAW" ];
        writable = [ "/var/lib/kea" "/run/phoenix-kea" ];
      }) {
        environment = {
          KEA_LOCKFILE_DIR = "/run/phoenix-kea";
          KEA_PIDFILE_DIR = "/run/phoenix-kea";
          KEA_DHCP_DATA_DIR = "/var/lib/kea";
        };
      };

      phoenix-unbound = service {
        description = "DNS resolver";
        command = "${pkgs.unbound}/bin/unbound -d -p -c /run/phoenix/unbound.conf";
        user = "unbound";
        capabilities = [ "CAP_NET_BIND_SERVICE" ];
        writable = [ "/var/lib/unbound" "/run/phoenix-unbound" ];
      };

      phoenix-keepalived = {
        description = "Decides which firewall of a pair is active";
        after = [ "network.target" "phoenix-conntrackd.service" ];
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = hardening // {
          ExecStart = "${lib.getExe pkgs.keepalived} --dont-fork --vrrp --use-file /run/phoenix/keepalived.conf --pid /run/phoenix-keepalived/main.pid --vrrp_pid /run/phoenix-keepalived/vrrp.pid";
          ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
          RuntimeDirectory = "phoenix-keepalived";
          CapabilityBoundingSet = [ "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_SETUID" "CAP_SETGID" ];
          ReadWritePaths = [ "/run/phoenix/ha" ];
          # It sets options of its interfaces there.
          ProtectKernelTunables = false;
          Restart = "always";
          RestartSec = 2;
        };
      };

      phoenix-conntrackd = {
        description = "Copies the session table to the other firewall of a pair";
        after = [ "network.target" ];
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = hardening // {
          ExecStart = conntrackd;
          # Both sides need everything again after a start.
          ExecStartPost = "-" + pkgs.writeShellScript "phoenix-conntrackd-started" ''
            for try in $(${pkgs.coreutils}/bin/seq 20); do
              ${conntrackd} -s > /dev/null 2>&1 && break
              ${pkgs.coreutils}/bin/sleep 0.1
            done
            ${conntrackd} -n
            ${conntrackd} -B
          '';
          RuntimeDirectory = "phoenix-conntrackd";
          CapabilityBoundingSet = [ "CAP_NET_ADMIN" "CAP_SYS_NICE" ];
          Restart = "always";
          RestartSec = 2;
        };
      };

      phoenix-zebra = routing "zebra" "Puts routes from neighbours into the kernel" "";
      phoenix-ospfd = lib.recursiveUpdate (routing "ospfd" "OSPF" "-f /run/phoenix/ospfd.conf") {
        after = [ "network.target" "phoenix-zebra.service" ];
        bindsTo = [ "phoenix-zebra.service" ];
      };

      phoenix-traefik = lib.recursiveUpdate (service {
        description = "Publishes web sites";
        command = "${pkgs.traefik}/bin/traefik --configFile=/run/phoenix/traefik.yaml";
        user = "traefik";
        capabilities = [ ];
        writable = [ "/var/lib/phoenix-traefik" "/var/log/phoenix-traefik" ];
      }) {
        serviceConfig.UMask = "0027";
      };

      phoenix-crowdsec = lib.recursiveUpdate (service {
        description = "Finds attackers";
        command = "${pkgs.crowdsec}/bin/crowdsec -c /run/phoenix/crowdsec/config.yaml -no-capi";
        user = "crowdsec";
        capabilities = [ ];
        writable = [ "/var/lib/phoenix-crowdsec" ];
      }) {
        path = [ pkgs.crowdsec pkgs.coreutils ];
        serviceConfig = {
          Restart = "always";
          ExecStartPre = pkgs.writeShellScript "phoenix-crowdsec-prepare" ''
            set -e
            install -m 0600 ${crowdsecRules}/data/* /var/lib/phoenix-crowdsec/
            # phoenixd keeps the list. Old decisions would undo what happened since.
            rm -f /var/lib/phoenix-crowdsec/crowdsec.db*
            touch /var/lib/phoenix-crowdsec/credentials.yaml
            chmod 0600 /var/lib/phoenix-crowdsec/credentials.yaml
            run() { cscli -c /run/phoenix/crowdsec/config.yaml "$@"; }
            run machines add phoenix --auto --force -f /var/lib/phoenix-crowdsec/credentials.yaml
            run bouncers add phoenixd -k "$(cat /run/phoenix/crowdsec/key)" > /dev/null
          '';
        };
      };

      phoenix-suricata = lib.recursiveUpdate (service {
        description = "Finds attacks in the traffic";
        command = "${pkgs.suricata}/bin/suricata -c /run/phoenix/suricata.yaml --af-packet";
        user = "suricata";
        capabilities = [ "CAP_NET_ADMIN" "CAP_NET_RAW" ];
        writable = [ "/var/log/phoenix-suricata" ];
      }) {
        environment.TZ = "UTC";
        serviceConfig = {
          Restart = "always";
          # Compiled patterns.
          MemoryDenyWriteExecute = false;
          # Traffic goes first, and when memory is short, this one ends.
          Nice = 10;
          OOMScoreAdjust = 800;
        };
      };

      phoenix-chrony = lib.recursiveUpdate (service {
        description = "Time synchronisation";
        command = "${pkgs.chrony}/bin/chronyd -d -U -f /run/phoenix/chrony.conf";
        user = "chrony";
        capabilities = [ "CAP_SYS_TIME" ];
        writable = [ "/var/lib/chrony" ];
      }) {
        # For its process id. It refuses a directory that others can read.
        serviceConfig = { RuntimeDirectory = "chrony"; RuntimeDirectoryMode = "0750"; };
      };
    };

    environment.systemPackages = [ cfg.package ] ++ (with pkgs; [ conntrack-tools dnsutils nftables tcpdump wireguard-tools ]);
    documentation.enable = false;
    system.stateVersion = "26.11";
  };
}
