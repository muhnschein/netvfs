#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import contextlib
import io
import pathlib
import tempfile
import unittest
from unittest import mock

import changelog as cl

FLAT = """# Changelog

## Unreleased

- Old change. ([#10])

[#10]: https://example.org/pull/10

## 1.0.0

- First release. ([#1])

[#1]: https://example.org/pull/1
"""

GROUPED = """# Changelog

## Unreleased

### SFTP

- Old sftp change. ([#10])

### SMB

- Old smb change. ([#11])

[#10]: https://example.org/pull/10
[#11]: https://example.org/pull/11

## 1.0.0
"""


class Repo:
    def __init__(self, changelog, fragments):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        (self.root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        if fragments:
            (self.root / "changelog.d").mkdir()
        for name, text in fragments.items():
            (self.root / "changelog.d" / name).write_text(text, encoding="utf-8")

    def run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cl.main(list(argv), self.root)
        self.out = out.getvalue()
        return code, err.getvalue()

    def changelog(self):
        return (self.root / "CHANGELOG.md").read_text(encoding="utf-8")

    def fragments(self):
        folder = self.root / "changelog.d"
        return sorted(path.name for path in folder.iterdir()) if folder.is_dir() else []

    def close(self):
        self.temp.cleanup()


class Base(unittest.TestCase):
    def repo(self, changelog, fragments=None):
        repo = Repo(changelog, fragments or {})
        self.addCleanup(repo.close)
        return repo


def link(number):
    return f"[#{number}]: {cl.PULL_URL}{number}"


class Collect(Base):
    def test_appends_fragment_lines_with_their_pull_request_link(self):
        repo = self.repo(FLAT, {"12.md": "- New change.\n- Second new change.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(), FLAT.replace(
            "- Old change. ([#10])\n",
            "- Old change. ([#10])\n- New change. ([#12])\n- Second new change. ([#12])\n").replace(
            "[#10]: https://example.org/pull/10\n", f"[#10]: https://example.org/pull/10\n{link(12)}\n"))

    def test_puts_lines_under_their_heading_and_new_headings_last(self):
        repo = self.repo(GROUPED, {"12.md": "### SMB\n\n- New smb change.\n\n### FTPS\n\n- New ftps change.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(), GROUPED.replace(
            "- Old smb change. ([#11])\n\n",
            "- Old smb change. ([#11])\n- New smb change. ([#12])\n\n### FTPS\n\n- New ftps change. ([#12])\n\n").replace(
            "[#11]: https://example.org/pull/11\n", f"[#11]: https://example.org/pull/11\n{link(12)}\n"))

    def test_lines_before_any_heading_go_above_the_first_heading(self):
        repo = self.repo(GROUPED, {"12.md": "- Everywhere.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertIn("## Unreleased\n\n- Everywhere. ([#12])\n\n### SFTP\n", repo.changelog())

    def test_orders_fragments_by_number_whatever_the_folder_order(self):
        repo = self.repo(FLAT, {"100.md": "- Hundred.\n", "9.md": "- Nine.\n", "10.md": "- Ten.\n"})
        listed = pathlib.Path.iterdir
        with mock.patch.object(pathlib.Path, "iterdir", autospec=True,
                               side_effect=lambda folder: iter(sorted(listed(folder), key=lambda p: -int(p.stem)))):
            self.assertEqual(repo.run("--collect"), (0, ""))
        text = repo.changelog()
        self.assertLess(text.index("- Nine. ([#9])"), text.index("- Ten. ([#10])"))
        self.assertLess(text.index("- Ten. ([#10])"), text.index("- Hundred. ([#100])"))
        self.assertLess(text.index(link(9)), text.index("[#10]: "))
        self.assertLess(text.index("[#10]: "), text.index(link(100)))

    def test_trailing_spaces_and_blank_lines_in_fragment_are_ignored(self):
        repo = self.repo(GROUPED, {"12.md": "### SMB  \n   \n- New smb change.  \n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertIn("- Old smb change. ([#11])\n- New smb change. ([#12])\n\n[#10]", repo.changelog())

    def test_heading_repeated_in_fragment_keeps_all_its_lines(self):
        repo = self.repo(GROUPED, {"12.md": "### SMB\n- A.\n### SFTP\n- B.\n### SMB\n- C.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        text = repo.changelog()
        self.assertIn("- Old sftp change. ([#10])\n- B. ([#12])\n\n### SMB", text)
        self.assertIn("- Old smb change. ([#11])\n- A. ([#12])\n- C. ([#12])\n\n[#10]", text)

    def test_unreleased_as_last_section(self):
        last = "# Changelog\n\n## Unreleased\n\n- Old. ([#10])\n\n[#10]: https://example.org/pull/10\n"
        repo = self.repo(last, {"12.md": "- New.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(), last.replace("- Old. ([#10])\n", "- Old. ([#10])\n- New. ([#12])\n") + f"{link(12)}\n")

    def test_changelog_without_final_newline(self):
        repo = self.repo("# Changelog\n\n## Unreleased\n\n## 1.0.0", {"12.md": "- New.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(), f"# Changelog\n\n## Unreleased\n\n- New. ([#12])\n\n{link(12)}\n\n## 1.0.0")

    def test_says_how_many_fragments_it_collected(self):
        repo = self.repo(FLAT, {"12.md": "- New.\n", "13.md": "- Newer.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.out, "changelog: 2 fragments collected\n")

    def test_sorts_new_links_in_among_existing_ones(self):
        repo = self.repo(FLAT, {"5.md": "- Older number.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertIn(f"\n{link(5)}\n[#10]: https://example.org/pull/10\n\n## 1.0.0", repo.changelog())

    def test_keeps_the_existing_link_of_a_pull_request(self):
        repo = self.repo(FLAT, {"10.md": "- Same pull request again.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog().count("[#10]: "), 1)
        self.assertIn("[#10]: https://example.org/pull/10\n", repo.changelog())

    def test_deletes_collected_fragments(self):
        repo = self.repo(FLAT, {"12.md": "- New.\n", "13.md": "- Newer.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.fragments(), [])

    def test_creates_unreleased_above_the_latest_version_when_missing(self):
        repo = self.repo("# Changelog\n\n## 1.0.0\n\n- First.\n", {"12.md": "- New.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(),
                         f"# Changelog\n\n## Unreleased\n\n- New. ([#12])\n\n{link(12)}\n\n## 1.0.0\n\n- First.\n")

    def test_creates_unreleased_above_the_latest_version_right_under_the_title(self):
        repo = self.repo("# Changelog\n## 1.0.0\n- First.\n", {"12.md": "- New.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(),
                         f"# Changelog\n## Unreleased\n\n- New. ([#12])\n\n{link(12)}\n\n## 1.0.0\n- First.\n")

    def test_creates_unreleased_in_changelog_without_versions(self):
        repo = self.repo("# Changelog\n", {"12.md": "- New.\n"})
        self.assertEqual(repo.run("--collect"), (0, ""))
        self.assertEqual(repo.changelog(), f"# Changelog\n\n## Unreleased\n\n- New. ([#12])\n\n{link(12)}\n")

    def test_without_fragments_changes_nothing(self):
        for text in [FLAT, GROUPED, "# Changelog\n\n## Unreleased\n\n## 1.0.0\n"]:
            repo = self.repo(text)
            self.assertEqual(repo.run("--collect"), (0, ""))
            self.assertEqual(repo.changelog(), text)

    def test_bad_fragment_leaves_changelog_and_fragments_alone(self):
        repo = self.repo(FLAT, {"12.md": "- Fine.\n", "13.md": "Not a line.\n"})
        code, err = repo.run("--collect")
        self.assertEqual(code, 1)
        self.assertIn("13.md:1: not a '- ' line", err)
        self.assertEqual(repo.changelog(), FLAT)
        self.assertEqual(repo.fragments(), ["12.md", "13.md"])


class Check(Base):
    def assert_refused(self, fragments, message, changelog=FLAT):
        repo = self.repo(changelog, fragments)
        code, err = repo.run("--check")
        self.assertEqual(code, 1)
        self.assertIn(message, err)

    def test_accepts_good_fragments(self):
        repo = self.repo(GROUPED, {"12.md": "### SFTP\n\n- Fine.\n", "13.md": "- Also fine.\n"})
        self.assertEqual(repo.run("--check"), (0, ""))
        self.assertEqual(repo.changelog(), GROUPED)
        self.assertEqual(repo.fragments(), ["12.md", "13.md"])

    def test_refuses_name_that_is_not_a_pull_request_number(self):
        for name in ["fix-pdf.md", "012.md", "12.txt", "12.md.orig", "12xmd", "1\u0662.md"]:
            self.assert_refused({name: "- Fine.\n"}, "name must be the pull request number")

    def test_refuses_line_that_is_neither_bullet_nor_heading(self):
        for line in ["Some prose.", "-No space.", "* Star.", "## Version", "- ", "### "]:
            self.assert_refused({"12.md": f"- Fine.\n{line}\n"}, "12.md:2: not a '- ' line")

    def test_refuses_fragment_without_lines(self):
        self.assert_refused({"12.md": "\n"}, "12.md: no '- ' line")

    def test_refuses_heading_without_lines(self):
        self.assert_refused({"12.md": "- Fine.\n### SFTP\n"}, "heading 'SFTP' has no '- ' line")

    def test_refuses_pull_request_link_in_fragment(self):
        for line in ["- Fine. ([#12])", "- Fine [#12]."]:
            self.assert_refused({"12.md": f"{line}\n"}, "leave out the pull request link")

    def test_accepts_changelog_right_after_a_release(self):
        released = "# Changelog\n\n## 1.0.0\n\n- First. ([#1])\n\n[#1]: https://example.org/pull/1\n"
        for fragments in [{}, {"12.md": "- New.\n"}]:
            repo = self.repo(released, fragments)
            self.assertEqual(repo.run("--check"), (0, ""))
            self.assertEqual(repo.changelog(), released)

    def test_refuses_link_line_with_more_after_it(self):
        self.assert_refused({}, "CHANGELOG.md:7: not a '- ' line",
                            FLAT.replace("pull/10\n", "pull/10 and more\n", 1))

    def assert_message_not_crash(self, repo, name):
        code, err = repo.run("--check")
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("changelog: "), err)
        self.assertIn(name, err)

    def test_folder_named_like_fragment_gives_message_not_crash(self):
        repo = self.repo(FLAT, {"12.md": "- Fine.\n"})
        (repo.root / "changelog.d" / "12.md").unlink()
        (repo.root / "changelog.d" / "12.md").mkdir()
        self.assert_message_not_crash(repo, "12.md")

    def test_missing_changelog_gives_message_not_crash(self):
        repo = self.repo(FLAT)
        (repo.root / "CHANGELOG.md").unlink()
        self.assert_message_not_crash(repo, "CHANGELOG.md")

    def test_fragment_not_in_utf8_gives_message_not_crash(self):
        repo = self.repo(FLAT, {"12.md": "- Fine.\n"})
        (repo.root / "changelog.d" / "12.md").write_bytes(b"- Caf\xe9.\n")
        self.assert_message_not_crash(repo, "utf-8")

    def test_refuses_unreleased_not_in_collected_shape(self):
        self.assert_refused({}, "not in the shape --collect writes",
                            FLAT.replace("- Old change. ([#10])\n\n", "- Old change. ([#10])\n"))

    def test_refuses_prose_in_unreleased(self):
        self.assert_refused({}, "CHANGELOG.md:5: not a '- ' line", FLAT.replace("- Old", "Intro.\n\n- Old"))

    def test_this_repository_passes(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cl.main(["--check"]), 0, err.getvalue())


class Usage(Base):
    def test_unknown_arguments_print_usage(self):
        repo = self.repo(FLAT, {"12.md": "- New.\n"})
        for argv in [[], ["--collect", "--check"], ["--fix"]]:
            code, err = repo.run(*argv)
            self.assertEqual(code, 2)
            self.assertIn("usage:", err)
        self.assertEqual(repo.changelog(), FLAT)
        self.assertEqual(repo.fragments(), ["12.md"])


if __name__ == "__main__":
    unittest.main()
