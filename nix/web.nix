{ lib, buildNpmPackage, importNpmLock }:
buildNpmPackage {
  pname = "phoenix-fw-web";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ../web;
    fileset = lib.fileset.unions [ ../web/src ../web/public ../web/index.html ../web/portal.html ../web/package.json ../web/package-lock.json ../web/tsconfig.json ../web/vite.config.ts ];
  };
  npmDeps = importNpmLock { npmRoot = ../web; };
  npmConfigHook = importNpmLock.npmConfigHook;
  npmFlags = [ "--ignore-scripts" ];
  doCheck = true;
  checkPhase = "npm run check";
  installPhase = "cp -r dist $out";
}
