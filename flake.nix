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
    in
    {
      nixosModules.phoenix = { ... }: {
        imports = [ ./nix/phoenix.nix ];
        services.phoenix.package = nixpkgs.lib.mkDefault self.packages.${system}.phoenixd;
        services.phoenix.web = nixpkgs.lib.mkDefault self.packages.${system}.web;
      };
      nixosConfigurations.appliance = appliance;

      packages.${system} = {
        phoenixd = pkgs.callPackage ./nix/package.nix { };
        web = pkgs.callPackage ./nix/web.nix { };
        image = pkgs.callPackage ./nix/image.nix { nixos = appliance; };
        ova = pkgs.callPackage ./nix/ova.nix { image = self.packages.${system}.image; };
      };

      checks.${system}.gateway = pkgs.testers.runNixOSTest (import ./nix/test-gateway.nix { phoenix = self.nixosModules.phoenix; });
    };
}
