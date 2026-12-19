{
  description = "Multi-user MCP server for ThingsBoard PE";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAll = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ] (s: f nixpkgs.legacyPackages.${s});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "tb-mcp";
          version = (fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./crates ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          # rustls uses aws-lc-rs; nixpkgs links the system AWS-LC instead of building it.
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.aws-lc ];
          # reqwest loads the system CA store at startup; the build sandbox has none.
          nativeCheckInputs = [ pkgs.cacert ];
          meta = {
            description = "Multi-user MCP server for ThingsBoard PE with OAuth login via personal API keys";
            homepage = "https://github.com/jrhahn/tb-mcp";
            license = pkgs.lib.licenses.mit;
            mainProgram = "tb-mcp";
          };
        };
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = with pkgs; [ clippy rustfmt cargo-deny cargo-llvm-cov ];
        };
      });
    };
}
