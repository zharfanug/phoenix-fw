{
  description = "Phoenix FW, a firewall appliance for virtual machines";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      appliance = nixpkgs.lib.nixosSystem {
        modules = [ self.nixosModules.phoenix ./nix/appliance.nix { nixpkgs.hostPlatform = system; } ];
      };
      # For testing upgrades: one that works and one whose daemon does not start.
      variant = version: module: pkgs.callPackage ./nix/upgrade.nix {
        nixos = appliance.extendModules { modules = [ { services.phoenix.version = nixpkgs.lib.mkForce version; } module ]; };
      };
      common = import ./nix/test-common.nix { phoenix = self.nixosModules.phoenix; };
      test = file: pkgs.testers.runNixOSTest (import file { inherit common; });
    in
    {
      nixosModules.phoenix = { ... }: {
        imports = [ ./nix/phoenix.nix ];
        services.phoenix.package = nixpkgs.lib.mkDefault self.packages.${system}.phoenixd;
        services.phoenix.version = nixpkgs.lib.mkDefault (nixpkgs.lib.importTOML ./Cargo.toml).package.version;
        services.phoenix.upgradeKeys = nixpkgs.lib.mkDefault ./nix/upgrade-keys;
        services.phoenix.web = nixpkgs.lib.mkDefault self.packages.${system}.web;
      };
      nixosConfigurations.appliance = appliance;

      packages.${system} = {
        phoenixd = pkgs.callPackage ./nix/package.nix { };
        web = pkgs.callPackage ./nix/web.nix { };
        image = pkgs.callPackage ./nix/image.nix { nixos = appliance; };
        upgrade = pkgs.callPackage ./nix/upgrade.nix { nixos = appliance; };
        test-upgrades = pkgs.linkFarm "test-upgrades" {
          good = variant "99.1" { };
          broken = variant "99.2" {
            systemd.services.phoenixd.serviceConfig.ExecStart = nixpkgs.lib.mkForce "${pkgs.coreutils}/bin/false";
            systemd.services.phoenix-healthy.serviceConfig.TimeoutStartSec = 15;
          };
        };
        ova = pkgs.callPackage ./nix/ova.nix { image = self.packages.${system}.image; };
      };

      checks.${system} = {
        gateway = test ./nix/test-gateway.nix;
        admins = test ./nix/test-admins.nix;
        pair = test ./nix/test-pair.nix;
        vpn = test ./nix/test-vpn.nix;
        ospf = test ./nix/test-ospf.nix;
        apps = test ./nix/test-apps.nix;
        sites = test ./nix/test-sites.nix;
        guard = test ./nix/test-guard.nix;
        detect = test ./nix/test-detect.nix;
        limits = test ./nix/test-limits.nix;
      };
    };
}
