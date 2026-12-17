{
  lib,
  rustPlatform,
}:
let
  root = ../.;
  workspace = (builtins.fromTOML (builtins.readFile (root + "/Cargo.toml"))).workspace.package;
in
rustPlatform.buildRustPackage {
  pname = "qeer";
  inherit (workspace) version;

  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (root + "/Cargo.toml")
      (root + "/Cargo.lock")
      (root + "/crates")
      (root + "/spec")
    ];
  };

  cargoLock.lockFile = root + "/Cargo.lock";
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
    platforms = lib.platforms.unix;
  };
}
