#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import re
import subprocess
import sys

import no_comments as nc

PROJECT = "netvfs"
HELPERS = ("rust/netvfs-vfs/tests/wait/mod.rs", "rust/netvfs-vfs/tests/wait/thread.rs", "tests/common/waituntil.h")
SIMULATORS = (
    "rust/netvfs-bridge/src/locations/mock.rs",
    "rust/netvfs-sftp/src/testserver.rs",
    "tests/common/fakebackend.cpp",
    "tests/unit/ops/memorybackend.cpp",
)
QUIET_WORDS = {"nothing", "never", "no", "not", "none", "stay", "stays", "only"}
SLOW_WORDS = {"slow", "slowly", "stall", "stalls", "stalled", "trickled", "paced", "delayed"}
RUST_TEST_FILE = re.compile(
    r"^rust/[^/]+/(tests/|src/(.*/)?(tests|\w+_tests|testing|testutil|testserver|mock)\.rs$|src/(.*/)?tests/)"
)
CPP_TEST_FILE = re.compile(r"^tests/.*\.(cpp|h)$")
SLEEPS = {
    "rust": re.compile(r"\b(sleep|sleep_until|msleep|usleep)\s*\("),
    "cpp": re.compile(r"\b(qWait|qSleep|sleep|msleep|usleep|nanosleep|sleep_for|sleep_until)\s*\("),
}
FUNCTIONS = {"rust": re.compile(r"\bfn\s+(\w+)"), "cpp": re.compile(r"\b([A-Za-z_]\w*)\s*(?=\()")}
NO_FUNCTION = {"if", "for", "while", "switch", "catch", "foreach", "Q_FOREACH", "return", "sizeof", "decltype"}
CFG_TEST = re.compile(r"#\[cfg\(test\)\]")
PAUSED = re.compile(r"start_paused\s*=\s*true|\btime::pause\s*\(")
OPEN, CLOSE = "([", ")]"


class Literals(nc.CScanner):
    def __init__(self, text, lang):
        super().__init__(text, lang)
        self.literals = []

    def literal(self, end, kind='"'):
        self.literals.append((self.i, end))
        return super().literal(end, kind)


def language(path):
    if path.endswith(".rs"):
        return "rust"
    if path.endswith((".cpp", ".h")):
        return "cpp"
    return None


def code_of(text, lang):
    scanner = Literals(text, lang)
    code = text
    for s, e in scanner.run() + scanner.literals:
        code = code[:s] + " " * (min(e, len(code)) - s) + code[e:]
    return code


def block_end(code, start):
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def body_after(code, start):
    depth = 0
    for i in range(start, len(code)):
        c = code[i]
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0 and c == ";":
            return None
        elif depth == 0 and c == "{":
            return i, block_end(code, i)
    return None


def functions(code, lang):
    out = []
    for m in FUNCTIONS[lang].finditer(code):
        body = None if m.group(1) in NO_FUNCTION else body_after(code, m.end())
        if body:
            out.append((m.start(), body[1], m.group(1)))
    return out


def attributes_before(code, start):
    lines = code[:start].split("\n")
    head = [lines.pop()]
    while lines and lines[-1].strip().startswith("#["):
        head.append(lines.pop())
    return "\n".join(reversed(head))


def test_regions(path, code, lang):
    if lang == "cpp" or RUST_TEST_FILE.match(path):
        return [(0, len(code))]
    bodies = ((m.start(), body_after(code, m.end())) for m in CFG_TEST.finditer(code))
    return [(start, body[1]) for start, body in bodies if body]


def words(name):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return {w.lower() for w in spaced.split("_") if w}


def allowed(code, at, fns):
    around = [f for f in fns if f[0] <= at < f[1]]
    if any(PAUSED.search(attributes_before(code, s)) or PAUSED.search(code[s:e]) for s, e, _ in around):
        return True
    return bool(around) and bool(words(max(around)[2]) & (QUIET_WORDS | SLOW_WORDS))


def checked(path):
    lang = language(path)
    if lang is None or path in HELPERS or path in SIMULATORS:
        return False
    return path.startswith("rust/") if lang == "rust" else bool(CPP_TEST_FILE.match(path))


def offences(path, text):
    if not checked(path):
        return []
    lang = language(path)
    code = code_of(text, lang)
    fns = functions(code, lang)
    regions = test_regions(path, code, lang)
    sleeps = [m.start() for m in SLEEPS[lang].finditer(code)]
    return [at for at in sleeps if any(s <= at < e for s, e in regions) and not allowed(code, at, fns)]


def tracked():
    files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.decode()
    return [p for p in files.split("\0") if p and checked(p)]


def report(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    found = offences(path, text)
    lines = text.split("\n")
    for at in found:
        line = text.count("\n", 0, at)
        print(f"{path}:{line + 1}: {lines[line].strip()[:80]}")
    return len(found)


def main(argv):
    wanted = set(argv)
    bad = sum(report(p) for p in tracked() if not wanted or p in wanted)
    if bad:
        print(
            f"test-waits: {bad} sleep(s) in {PROJECT} test code. Wait on a condition with "
            f"{' or '.join(HELPERS)}, or name the function for what must not happen "
            f"({', '.join(sorted(QUIET_WORDS))}) or for the slowness it fakes "
            f"({', '.join(sorted(SLOW_WORDS))}); AGENTS.md \"New tests\".",
            file=sys.stderr,
        )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
