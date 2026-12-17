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
      toolchainFor = pkgs: pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      platformFor =
        pkgs:
        let
          toolchain = toolchainFor pkgs;
        in
        pkgs.makeRustPlatform {
          cargo = toolchain;
          rustc = toolchain;
        };
      packageFor = pkgs: pkgs.callPackage ./nix/package.nix { rustPlatform = platformFor pkgs; };
      staticFor =
        pkgs:
        let
          base = packageFor pkgs;
          target = pkgs.pkgsStatic.stdenv.hostPlatform.rust.rustcTarget;
          toolchain = (toolchainFor pkgs).override { targets = [ target ]; };
          rustPlatform = pkgs.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        in
        pkgs.stdenv.mkDerivation {
          pname = "qeer-static";
          inherit (base)
            version
            src
            cargoDeps
            meta
            ;
          nativeBuildInputs = [
            rustPlatform.cargoSetupHook
            toolchain
          ];
          buildPhase = ''
            runHook preBuild
            cargo build --release --frozen --package qeer --target ${target}
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm755 target/${target}/release/qeer $out/bin/qeer
            runHook postInstall
          '';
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

      checks = forAll (pkgs: {
        nixpkgs-rust = pkgs.callPackage ./nix/package.nix { };
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell { packages = [ (toolchainFor pkgs) ]; };
      });

      formatter = forAll (pkgs: pkgs.nixfmt-rfc-style);
    };
}
