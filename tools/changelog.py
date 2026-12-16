#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PULL_URL = "https://github.com/muhnschein/netvfs/pull/"
CHANGELOG = "CHANGELOG.md"
UNRELEASED = "## Unreleased"
FRAGMENT_NAME = re.compile(r"[1-9]\d*\.md", re.ASCII)
LINK = re.compile(r"\[#(\d+)\]: (\S+)", re.ASCII)


class ChangelogError(Exception):
    pass


def parse_groups(numbered, where):
    groups = {None: []}
    heading = None
    for number, line in numbered:
        if line.startswith("### ") and line[4:].strip():
            heading = line[4:].strip()
            groups.setdefault(heading, [])
        elif line.startswith("- ") and line[2:].strip():
            groups[heading].append(line[2:].strip())
        elif line.strip():
            raise ChangelogError(f"{where}:{number}: not a '- ' line or a '### ' heading: {line}")
    return groups


def read_fragment(path):
    if not FRAGMENT_NAME.fullmatch(path.name):
        raise ChangelogError(f"{path}: name must be the pull request number, like 607.md")
    groups = parse_groups(enumerate(path.read_text(encoding="utf-8").splitlines(), 1), path)
    if not any(groups.values()):
        raise ChangelogError(f"{path}: no '- ' line")
    for heading, bullets in groups.items():
        if heading is not None and not bullets:
            raise ChangelogError(f"{path}: heading '{heading}' has no '- ' line")
        for bullet in bullets:
            if "[#" in bullet:
                raise ChangelogError(f"{path}: leave out the pull request link, collecting adds it: {bullet}")
    return int(path.stem), groups


def read_fragments(root):
    folder = root / "changelog.d"
    if not folder.is_dir():
        return []
    return sorted((read_fragment(path) for path in folder.iterdir()), key=lambda fragment: fragment[0])


def split_changelog(text):
    lines = text.split("\n")
    if UNRELEASED in lines:
        start = lines.index(UNRELEASED)
    else:
        start = next((index for index, line in enumerate(lines) if line.startswith("## ")), len(lines))
        lines[start:start] = [UNRELEASED]
    end = next((index for index in range(start + 1, len(lines)) if lines[index].startswith("## ")), len(lines))
    return lines[:start], list(enumerate(lines[start + 1:end], start + 2)), lines[end:]


def parse_unreleased(body):
    links = {}
    rest = []
    for number, line in body:
        match = LINK.fullmatch(line)
        if match:
            links[int(match.group(1))] = match.group(2)
        else:
            rest.append((number, line))
    return parse_groups(rest, CHANGELOG), links


def render_unreleased(groups, links):
    lines = [UNRELEASED, ""]
    for heading, bullets in groups.items():
        if heading is not None:
            lines += [f"### {heading}", ""]
        if bullets:
            lines += [f"- {bullet}" for bullet in bullets] + [""]
    if links:
        lines += [f"[#{number}]: {links[number]}" for number in sorted(links)] + [""]
    return lines


def merged(text, fragments):
    head, body, tail = split_changelog(text)
    groups, links = parse_unreleased(body)
    for number, fragment in fragments:
        for heading, bullets in fragment.items():
            groups.setdefault(heading, []).extend(f"{bullet} ([#{number}])" for bullet in bullets)
        links.setdefault(number, f"{PULL_URL}{number}")
    return "\n".join(head + render_unreleased(groups, links) + tail)


def check(root):
    read_fragments(root)
    text = (root / CHANGELOG).read_text(encoding="utf-8")
    if UNRELEASED in text.split("\n") and merged(text, []) != text:
        raise ChangelogError(f"{CHANGELOG}: '{UNRELEASED}' is not in the shape --collect writes")


def collect(root):
    fragments = read_fragments(root)
    path = root / CHANGELOG
    path.write_text(merged(path.read_text(encoding="utf-8"), fragments), encoding="utf-8")
    for number, _ in fragments:
        (root / "changelog.d" / f"{number}.md").unlink()
    return len(fragments)


def main(argv, root=ROOT):
    try:
        if argv == ["--check"]:
            check(root)
        elif argv == ["--collect"]:
            print(f"changelog: {collect(root)} fragments collected")
        else:
            print("usage: changelog.py --check | --collect", file=sys.stderr)
            return 2
    except (ChangelogError, OSError, UnicodeError) as error:
        print(f"changelog: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
