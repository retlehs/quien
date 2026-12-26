{
  description = "A better whois and domain intelligence toolkit";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.flake-utils.url = "github:numtide/flake-utils";

  outputs = {
    self,
    nixpkgs,
    flake-utils,
  }:
    flake-utils.lib.eachDefaultSystem (
      system: let
        pkgs = nixpkgs.legacyPackages.${system};
      in {
        packages = rec {
          default = quien;
          quien = pkgs.callPackage (
            {buildGoModule}:
              buildGoModule (finalAttrs: {
                pname = "quien";
                version = "0.13.0";
                vendorHash = "sha256-OaVDmzR606f+KgIxcvg/o07QtxUhE0WOwR+mCm1CddE=";
                src = ./.;

                env.CGO_ENABLED = 0;
                ldflags = [
                  "-s"
                  "-w"
                  "-X main.version=${finalAttrs.version}"
                ];
              })
          ) {};
        };

        apps = rec {
          default = quien;
          quien = flake-utils.lib.mkApp {drv = self.packages.${system}.quien;};
        };
      }
    );
}
