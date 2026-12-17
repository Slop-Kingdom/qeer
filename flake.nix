{
  description = "qeer: encrypt small files into QR codes and read them back";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
      forAll = f: lib.genAttrs systems (system: f (pkgsFor system));
      workspace = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package;
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./crates
          ./spec
        ];
      };
      toolchainFor = pkgs: pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      build =
        {
          pkgs,
          target ? pkgs,
          extraTargets ? [ ],
        }:
        let
          toolchain = (toolchainFor pkgs).override { targets = extraTargets; };
          rustPlatform = target.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        in
        rustPlatform.buildRustPackage {
          pname = "qeer";
          inherit (workspace) version;
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "qeer"
          ];
          cargoTestFlags = [ "--workspace" ];
          meta = {
            description = "Encrypt small files into QR codes and read them back";
            homepage = "https://github.com/Slop-Kingdom/qeer";
            license = lib.licenses.bsd0;
            mainProgram = "qeer";
            platforms = systems;
          };
        };
      packageFor = pkgs: build { inherit pkgs; };
      staticFor =
        pkgs:
        build {
          inherit pkgs;
          target = pkgs.pkgsStatic;
          extraTargets = [ pkgs.pkgsStatic.stdenv.hostPlatform.rust.rustcTarget ];
        };
    in
    {
      packages = forAll (
        pkgs:
        {
          default = packageFor pkgs;
          qeer = packageFor pkgs;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux { static = staticFor pkgs; }
      );

      apps = forAll (pkgs: {
        default = {
          type = "app";
          program = lib.getExe (packageFor pkgs);
        };
      });

      overlays.default = final: prev: {
        qeer = self.packages.${final.stdenv.hostPlatform.system}.default;
      };

      devShells = forAll (pkgs: {
        default = pkgs.mkShell { packages = [ (toolchainFor pkgs) ]; };
      });

      formatter = forAll (pkgs: pkgs.nixfmt-rfc-style);
    };
}
