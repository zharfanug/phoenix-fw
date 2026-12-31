# What CrowdSec looks for: how to read the log of Traefik, attacks on web sites,
# and rules of the web application firewall. All pinned, so nothing is
# downloaded by the firewall.
{ runCommand, fetchFromGitHub, python3, crowdsec }:
let
  hub = fetchFromGitHub {
    owner = "crowdsecurity";
    repo = "hub";
    rev = "5676e9bc15a609aeeef0a72bdfc4fabb28ded2a2";
    hash = "sha256-BQUOjMgC0fnzUGLm3apdKQQ02HBBA0/aLWN5vDLnM+4=";
  };
  lists = fetchFromGitHub {
    owner = "crowdsecurity";
    repo = "sec-lists";
    rev = "6548d996296db2868b78e2723a0b54f1925b57cc";
    hash = "sha256-hsqTHSetGFkjqZ4/Tq7XptJBNcbWm++o8EdLLRcU0q0=";
  };
in
runCommand "crowdsec-rules" { nativeBuildInputs = [ (python3.withPackages (p: [ p.pyyaml ])) ]; } ''
  python3 ${./crowdsec-rules.py} ${hub} ${lists} $out \
    parsers:crowdsecurity/syslog-logs \
    parsers:crowdsecurity/dateparse-enrich \
    collections:crowdsecurity/traefik \
    collections:crowdsecurity/appsec-virtual-patching \
    collections:crowdsecurity/appsec-generic-rules
  cp -r ${crowdsec}/share/crowdsec/config/patterns $out/config/
  echo "simulation: false" > $out/config/simulation.yaml
  mkdir -p $out/config/hub $out/config/notifications $out/config/plugins
  echo "{}" > $out/config/hub/.index.json
''
