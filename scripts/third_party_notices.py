#!/usr/bin/env python3
"""Collect the licenses of everything that is built into the freightctl program.

ELI5: whoever passes on a cake made with somebody else's flour says whose flour it
is and leaves their label on it. The program contains other people's libraries.
Their licenses ask for the same: every copy carries their names and texts.

  python3 scripts/third_party_notices.py           # after a library has changed
  python3 scripts/third_party_notices.py --check   # is the file up to date?

It asks Go which modules end up in the program on each system that it is built
for, and copies their license files, word for word, into THIRD_PARTY_NOTICES.txt.
A module without a license, or with one that is not known below, stops it: then a
person reads that license first. The browser code has its own list,
web/THIRD_PARTY_NOTICES.txt.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE = ROOT / "THIRD_PARTY_NOTICES.txt"
SYSTEMS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "amd64"), ("darwin", "arm64"))
NAMES = re.compile(r"(licen[cs]e|copying|notice|patents)([.-].*)?", re.IGNORECASE)
LINE = "=" * 78


def kind(text):
    """The name of a license that lets its code be a part of this program."""
    words = " ".join(text.split())
    if "Apache License" in words and "Version 2.0" in words:
        return "Apache-2.0"
    if "Permission is hereby granted, free of charge, to any person obtaining a copy" in words:
        return "MIT"
    if "Redistribution and use in source and binary forms" in words:
        return "BSD-3-Clause" if re.search("Neither the names? of|may not be used to endorse", words) else "BSD-2-Clause"
    if re.search("Permission to use, copy, modify, (and/or|and) distribute this software for any purpose with or without fee", words):
        return "ISC"
    return ""


def go(*arguments, **environment):
    done = subprocess.run(["sh", "scripts/go.sh", *arguments], cwd=ROOT, env={**os.environ, **environment}, capture_output=True, text=True)
    if done.returncode:
        sys.exit(done.stderr)
    return done.stdout


def modules():
    """Every module of the program, and the folders of its packages that are used."""
    found = {}
    for system, machine in SYSTEMS:
        text = go("list", "-deps", "-json=Dir,Module", "./cmd/freightctl", GOOS=system, GOARCH=machine, CGO_ENABLED="0")
        decoder, at = json.JSONDecoder(), 0
        while at < len(text.rstrip()):
            package, at = decoder.raw_decode(text, at)
            at += len(text[at:]) - len(text[at:].lstrip())
            module = package.get("Module")
            if module and not module.get("Main"):
                entry = found.setdefault(module["Path"], {"version": module["Version"], "dir": module["Dir"], "copy": (module.get("Replace") or {}).get("Path", ""), "folders": set()})
                entry["folders"].add(package["Dir"])
    return found


def texts(top, folders):
    """The license files of a module: at its top, and beside packages that are used."""
    top, seen = pathlib.Path(top), {}
    for folder in sorted({top, *(p for f in folders for p in [pathlib.Path(f), *pathlib.Path(f).parents] if top in p.parents)}):
        for path in sorted(folder.iterdir()):
            if path.is_file() and NAMES.fullmatch(path.name):
                seen[str(path.relative_to(top))] = path.read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n")
    return seen


def notices():
    parts = [("Go standard library and runtime", go("env", "GOVERSION").strip(), "", texts(go("env", "GOROOT").strip(), ()))]
    for path, m in sorted(modules().items()):
        parts.append((path, m["version"], m["copy"], texts(m["dir"], m["folders"])))
    index, bodies = [], {}
    for name, version, copy, files in parts:
        kinds = sorted({kind(text) for text in files.values()} - {""})
        if not kinds:
            sys.exit(f"{name} {version}: no license that this script knows. Read it, then add its kind.")
        note = f", changed: see {copy.removeprefix('./')}/ in the source" if copy else ""
        index.append(f"{name} {version} ({', '.join(kinds)}){note}")
        for file, text in files.items():
            bodies.setdefault(text, []).append(f"{name}: {file}")
    out = ["Other people's code in freightctl", "",
           "The freightctl program contains the libraries below. They keep their own",
           "licenses, which follow word for word. The code of the browser pages contains",
           "more; their list is web/THIRD_PARTY_NOTICES.txt. `freightctl licenses` prints",
           "both, after the license of freightctl itself.", "", *index, ""]
    for text, users in bodies.items():
        out += [LINE, *users, LINE, "", text, ""]
    return "\n".join(out)


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    now = notices()
    if sys.argv[1:]:
        if not FILE.exists() or FILE.read_text(encoding="utf-8") != now:
            sys.exit("THIRD_PARTY_NOTICES.txt does not match the libraries in the program. Run python3 scripts/third_party_notices.py")
        print("THIRD_PARTY_NOTICES.txt matches the libraries in the program.")
    else:
        FILE.write_text(now, encoding="utf-8")
