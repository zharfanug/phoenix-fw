"""Copies hub items, with everything they need, into a directory for CrowdSec."""
import json
import pathlib
import shutil
import sys

import yaml

hub, lists, out = map(pathlib.Path, sys.argv[1:4])
index = json.loads((hub / ".index.json").read_text())
KINDS = ["parsers", "postoverflows", "scenarios", "contexts", "appsec-rules", "appsec-configs", "collections"]
seen = set()


def take(kind, name):
    if (kind, name) in seen:
        return
    seen.add((kind, name))
    item = index[kind][name]
    source = hub / item["path"]
    if kind != "collections":
        to = out / "config" / kind / item.get("stage", "") / source.name
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, to)
        for part in yaml.safe_load_all(source.read_text()):
            for d in (part or {}).get("data") or []:
                path = d["source_url"].removeprefix("https://hub-data.crowdsec.net/")
                (out / "data").mkdir(parents=True, exist_ok=True)
                shutil.copy(lists / path, out / "data" / d["dest_file"])
    for k in KINDS:
        for n in item.get(k) or []:
            take(k, n)


for wanted in sys.argv[4:]:
    take(*wanted.split(":"))
