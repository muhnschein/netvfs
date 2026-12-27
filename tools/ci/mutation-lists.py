#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

RUN_ALL = [
    re.compile(p) for p in (
        r"^tools/mutation-check\.py$",
        r"^tools/ci/mutation-lists\.py$",
        r"^tools/ci/install-host-deps\.sh$",
        r"^Makefile$",
        r"\.pri$",
        r"^rust/rust-toolchain\.toml$",
        r"^vendor/",
        r"^tests/(common|fakeplugin)/",
    )
]
SHARED = [
    (re.compile(r"^rust/(Cargo\.(toml|lock)$|vendor/|netvfs-vfs/|netvfs-backend/)"), "rust/"),
    (re.compile(r"^tests/bridge/common/"), "tests/bridge/"),
    (re.compile(r"^tests/unit/fake/"), "tests/unit/"),
    (re.compile(r"^tests/interop/lib\.sh$"), "tests/interop/"),
]
WORKFLOW = ".github/workflows/ci.yml"
WORKFLOW_PARTS = ("", "changes", "mutation")
SUBDIRS = re.compile(r"^\s*TEMPLATE\s*=\s*subdirs\b", re.M)
MINUTES = {
    "bridge": 28, "smb": 13, "ops": 12, "helper": 6, "sftp": 6, "buteo": 6, "accounts": 6, "rs": 5,
    "qml": 5, "local": 4, "ffi": 3, "discovery": 3, "cli": 3, "core": 2, "url": 2, "packaging": 1,
}
UNMEASURED_MINUTES = 10
GROUP_MINUTES = 28
REPO_PATH = re.compile(r"(?:^|[\s=/])((?:src|tests|tools|rust|accounts)/[\w./-]+)")


def lists():
    return sorted(os.path.basename(p)[:-len(".json")]
                  for p in glob.glob(os.path.join(ROOT, "tests/mutations/*.json")))


def folder(path):
    parts = path.split("/")
    if parts[0] == "rust" and len(parts) > 2:
        return "/".join(parts[:2]) + "/"
    return os.path.dirname(path) + "/"


def area(name):
    with open(os.path.join(ROOT, "tests/mutations", name + ".json")) as f:
        mutations = json.load(f)
    prefixes = {"tests/mutations/" + name + ".json"}
    for m in mutations:
        prefixes.add(folder(m["file"]))
        for path in REPO_PATH.findall(m["test"]):
            prefixes.add(folder(path))
    return prefixes


def workflow_parts(text):
    parts = {"": []}
    name = ""
    in_jobs = False
    for line in text.splitlines():
        job = re.match(r"^  ([\w-]+):\s*$", line) if in_jobs else None
        if job:
            name = job.group(1)
            parts[name] = []
        elif line.rstrip() == "jobs:":
            in_jobs = True
        parts[name].append(line)
    return [parts.get(part) for part in WORKFLOW_PARTS]


def joins_projects(path):
    if not path.endswith(".pro"):
        return False
    try:
        with open(os.path.join(ROOT, path)) as f:
            return SUBDIRS.search(f.read()) is not None
    except OSError:
        return True


def classify(files, workflow_drives_lists=True):
    files = [f for f in files if f]
    names = lists()
    if not files:
        return names
    if any(p.search(f) for p in RUN_ALL for f in files) or any(joins_projects(f) for f in files):
        return names
    if workflow_drives_lists and WORKFLOW in files:
        return names
    parents = {parent for pattern, parent in SHARED for f in files if pattern.search(f)}
    chosen = []
    for name in names:
        prefixes = area(name)
        if (any(f.startswith(p) for p in prefixes for f in files)
                or any(p.startswith(parent) for p in prefixes for parent in parents)):
            chosen.append(name)
    return chosen


def groups(names):
    minutes = {name: MINUTES.get(name, UNMEASURED_MINUTES) for name in names}
    bins = []
    for name in sorted(names, key=lambda n: (-minutes[n], n)):
        for members in bins:
            if sum(minutes[m] for m in members) + minutes[name] <= GROUP_MINUTES:
                members.append(name)
                break
        else:
            bins.append([name])
    return [" ".join(members) for members in bins]


def workflow_drives_lists():
    old = subprocess.run(["git", "show", "HEAD^1:" + WORKFLOW], cwd=ROOT, capture_output=True, text=True)
    if old.returncode != 0:
        return True
    with open(os.path.join(ROOT, WORKFLOW)) as f:
        return workflow_parts(old.stdout) != workflow_parts(f.read())


def main():
    if sys.argv[1:] == ["--all"]:
        chosen = lists()
    elif sys.argv[1:] in (["--classify"], ["--classify", "--workflow-as-before"]):
        chosen = classify(sys.stdin.read().splitlines(), len(sys.argv) == 2)
    elif sys.argv[1:2] == ["--groups"]:
        print("groups=" + json.dumps(groups(sys.argv[2:]), separators=(",", ":")))
        return 0
    elif sys.argv[1:2] == ["--workflow-parts"]:
        with open(sys.argv[2]) as old, open(sys.argv[3]) as new:
            same = workflow_parts(old.read()) == workflow_parts(new.read())
        print("drives-lists=" + ("false" if same else "true"))
        return 0
    elif os.environ.get("EVENT") == "push":
        chosen = []
    elif os.environ.get("EVENT") != "pull_request":
        chosen = lists()
    else:
        diff = subprocess.run(["git", "diff", "--name-only", "HEAD^1", "HEAD"],
                              cwd=ROOT, capture_output=True, text=True)
        if diff.returncode != 0:
            print("mutation-lists: diff unreadable; running all", file=sys.stderr)
            chosen = lists()
        else:
            chosen = classify(diff.stdout.splitlines(), workflow_drives_lists())
    print("lists=" + json.dumps(chosen, separators=(",", ":")))
    if len(sys.argv) == 1:
        print("groups=" + json.dumps(groups(chosen), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
