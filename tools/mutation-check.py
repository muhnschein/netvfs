#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import glob
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAST_RELEASE = {
    "CARGO_PROFILE_RELEASE_LTO": "off",
    "CARGO_PROFILE_RS_RELEASE_LTO": "off",
    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
    "CARGO_PROFILE_RELEASE_INCREMENTAL": "true",
}


def run(cmd, env=None):
    return subprocess.run(cmd, shell=True, cwd=ROOT, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def tail(result):
    print("\n".join(result.stdout.splitlines()[-20:]))


def failed(what, result):
    print(f"BASELINE {what}")
    tail(result)


def unmutated_passes(mutations, build_dir, env):
    build = run(f"make -C {build_dir} -j{os.cpu_count()}", env)
    if build.returncode != 0:
        failed("build fails without any mutation", build)
        return False
    passes = True
    for command in dict.fromkeys(m["test"] for m in mutations):
        test = run(command, env)
        if test.returncode != 0:
            failed(f"test fails without any mutation: {command}", test)
            passes = False
    return passes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", default="build")
    parser.add_argument("files", nargs="*")
    args = parser.parse_args()
    files = args.files or sorted(glob.glob(os.path.join(ROOT, "tests/mutations/*.json")))

    env = dict(os.environ)
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    for name, value in FAST_RELEASE.items():
        env.setdefault(name, value)
    mutations = []
    for path in files:
        with open(path) as f:
            mutations += json.load(f)
    if not unmutated_passes(mutations, args.build, env):
        return 4
    survivors = []
    for m in mutations:
        target = os.path.join(ROOT, m["file"])
        with open(target) as f:
            original = f.read()
        count = original.count(m["search"])
        if count != 1:
            print(f"BROKEN   {m['name']}: search text found {count} times in {m['file']}")
            survivors.append(m["name"])
            continue
        try:
            with open(target, "w") as f:
                f.write(original.replace(m["search"], m["replace"]))
            build = run(f"make -C {args.build} -j{os.cpu_count()}", env)
            if build.returncode != 0:
                print(f"BROKEN   {m['name']}: does not build with the mutation")
                tail(build)
                survivors.append(m["name"])
                continue
            test = run(m["test"], env)
            if test.returncode == 0:
                print(f"SURVIVED {m['name']}")
                survivors.append(m["name"])
            else:
                print(f"KILLED   {m['name']}")
        finally:
            with open(target, "w") as f:
                f.write(original)
    run(f"make -C {args.build} -j{os.cpu_count()}", env)
    print(f"{len(mutations) - len(survivors)}/{len(mutations)} mutations killed")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
