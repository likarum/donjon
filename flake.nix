{
  description = "donjon — bwrap sandboxes described by a TOML file";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      # Linux only: isolation relies on bubblewrap.
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        donjon = pkgs.rustPlatform.buildRustPackage {
          pname = "donjon";
          version = (nixpkgs.lib.importTOML ./Cargo.toml).package.version;
          src = nixpkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # Path of bwrap fixed at build time: the sandbox does not depend on
          # the PATH of whoever launches it.
          env.DONJON_BWRAP = "${pkgs.bubblewrap}/bin/bwrap";
          meta = {
            description = "Bwrap sandboxes described by a TOML file";
            mainProgram = "donjon";
            license = with nixpkgs.lib.licenses; [ mit asl20 ];
            platforms = systems;
          };
        };
        default = donjon;
      });

      overlays.default = final: _: {
        donjon = self.packages.${final.stdenv.hostPlatform.system}.donjon;
      };

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.rustfmt pkgs.bubblewrap pkgs.python3 ];
        };
      });
    };
}
