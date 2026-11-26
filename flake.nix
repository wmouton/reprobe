{
  description = "Reprobe — independent reproducible-build verifier";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-26.05/nixexprs.tar.zst";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      eachSystem = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
    in {
      packages = eachSystem (pkgs: {
        default = pkgs.buildGoModule {
          pname = "reprobe";
          version = "0.1.0";
          src = ./.;
          vendorHash = null;
          subPackages = [ "cmd/reprobe" ];
          CGO_ENABLED = 0;
          ldflags = [ "-s" "-w" ];
          meta = with pkgs.lib; {
            description = "Independent reproducible-build verifier";
            homepage = "https://reprobe.dev";
            license = licenses.mit;
            platforms = platforms.linux;
          };
        };
      });
      checks = eachSystem (pkgs: {
        reprobe-tests = pkgs.buildGoModule {
          pname = "reprobe-tests";
          version = "0.1.0";
          src = ./.;
          vendorHash = null;
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            go test ./...
            runHook postCheck
          '';
          subPackages = [ "cmd/reprobe" ];
          CGO_ENABLED = 0;
        };
      });
    };
}
