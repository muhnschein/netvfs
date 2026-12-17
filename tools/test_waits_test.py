#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import contextlib
import io
import os
import subprocess
import tempfile
import unittest

import test_waits as tw

TEST = "rust/netvfs-x/tests/x.rs"
SOURCE = "rust/netvfs-x/src/x.rs"
CPP = "tests/unit/x/tst_x.cpp"


def lines(path, text):
    return [text.count("\n", 0, at) + 1 for at in tw.offences(path, text)]


class Rust(unittest.TestCase):
    def test_every_kind_of_sleep_in_a_test_file_is_found(self):
        text = (
            "async fn opens() {\n    tokio::time::sleep(D).await;\n    std::thread::sleep(D);\n"
            "    sleep(D).await;\n    tokio::time::sleep_until(at).await;\n}\n"
        )
        self.assertEqual(lines(TEST, text), [2, 3, 4, 5])

    def test_unit_test_and_test_support_files_are_test_code(self):
        text = "fn opens() {\n    sleep(D);\n}\n"
        for name in ("b/tests.rs", "b_tests.rs", "b/tests/c.rs", "testing.rs", "testutil.rs", "b/mock.rs"):
            self.assertEqual(lines(f"rust/netvfs-x/src/{name}", text), [2], name)

    def test_in_a_source_file_only_test_items_are_checked(self):
        text = (
            "async fn retry() {\n    tokio::time::sleep(BACKOFF).await;\n}\n\n"
            "#[cfg(test)]\nmod tests {\n    fn opens() {\n        sleep(D);\n    }\n}\n\n"
            "fn later() {\n    sleep(D);\n}\n"
        )
        self.assertEqual(lines(SOURCE, text), [8])

    def test_a_test_item_without_a_body_checks_nothing_after_it(self):
        text = "#[cfg(test)]\nmod tests;\n\nfn retry() {\n    sleep(D);\n}\n"
        self.assertEqual(lines(SOURCE, text), [])

    def test_a_test_named_for_what_must_not_happen_may_sleep(self):
        for name in ("a_poke_tries_nothing", "it_never_wakes", "makes_no_attempt", "is_not_served",
                     "rows_stay_put", "it_stays_paused", "only_one_runs", "finds_none"):
            self.assertEqual(lines(TEST, f"fn {name}() {{\n    sleep(D);\n}}\n"), [], name)

    def test_a_fake_named_for_its_slowness_may_sleep(self):
        for name in ("slow_server", "answers_slowly", "a_stall", "it_stalls", "stalled_requests_cancel",
                     "trickled", "paced", "cancel_delayed"):
            self.assertEqual(lines(TEST, f"fn {name}() {{\n    sleep(D);\n}}\n"), [], name)

    def test_a_word_inside_another_word_names_nothing(self):
        for name in ("notes_open", "nobody_home", "a_note", "wait_for_nothingness", "settle", "slowest", "install"):
            self.assertEqual(lines(TEST, f"fn {name}() {{\n    sleep(D);\n}}\n"), [2], name)

    def test_the_innermost_function_is_the_one_named(self):
        text = "fn it_never_wakes() {\n    fn settle() {\n        sleep(D);\n    }\n    sleep(D);\n}\n"
        self.assertEqual(lines(TEST, text), [3])

    def test_a_paused_clock_may_sleep(self):
        attribute = "#[tokio::test(start_paused = true)]\nasync fn backs_off() {\n    sleep(D).await;\n}\n"
        call = "#[tokio::test]\nasync fn backs_off() {\n    tokio::time::pause();\n    sleep(D).await;\n}\n"
        self.assertEqual(lines(TEST, attribute), [])
        self.assertEqual(lines(TEST, call), [])

    def test_a_paused_clock_covers_only_its_own_test(self):
        text = (
            "#[tokio::test(start_paused = true)]\nasync fn backs_off() {\n    sleep(D).await;\n}\n\n"
            "#[tokio::test]\nasync fn opens() {\n    sleep(D).await;\n}\n"
        )
        self.assertEqual(lines(TEST, text), [8])

    def test_strings_comments_and_other_names_are_no_sleep(self):
        text = (
            'fn opens() {\n    let _ = "sleep(1)";\n    // sleep(1)\n    let asleep = asleep(task);\n'
            "    Command::new(\"sleep\").arg(\"600\");\n    job.wait(D);\n}\n"
        )
        self.assertEqual(lines(TEST, text), [])

    def test_text_over_several_lines_keeps_the_line_count(self):
        text = 'fn opens() {\n    let _ = "one\n        two";\n    /* three\n    four */\n    sleep(D);\n}\n'
        self.assertEqual(lines(TEST, text), [6])

    def test_a_signature_with_a_semicolon_or_a_where_clause_keeps_its_body(self):
        array = "fn stays_put(key: [u8; 4]) {\n    sleep(D);\n}\n"
        bound = "fn stays_put<F>(f: F)\nwhere\n    F: Fn() -> bool,\n{\n    sleep(D);\n}\n"
        self.assertEqual(lines(TEST, array), [])
        self.assertEqual(lines(TEST, bound), [])

    def test_a_declaration_without_a_body_names_nothing(self):
        text = "trait Quiet {\n    fn stays_put(&self);\n}\n\nfn opens() {\n    sleep(D);\n}\n"
        self.assertEqual(lines(TEST, text), [6])

    def test_an_unclosed_block_runs_to_the_end(self):
        self.assertEqual(lines(TEST, "fn opens() {\n    sleep(D);\n"), [2])
        self.assertEqual(lines(TEST, "fn opens(\n    sleep(D);\n"), [2])

    def test_the_shared_helpers_and_the_fakes_may_sleep(self):
        text = "pub async fn eventually() {\n    tokio::time::sleep(POLL).await;\n}\n"
        for path in tw.HELPERS[:2] + tw.SIMULATORS[:2]:
            self.assertEqual(lines(path, text), [], path)
        self.assertEqual(lines("rust/netvfs-vfs/tests/other/mod.rs", text), [2])

    def test_code_outside_the_workspace_is_unchecked(self):
        text = "#[cfg(test)]\nmod tests {\n    fn opens() {\n        sleep(D);\n    }\n}\n"
        self.assertEqual(lines("vendor/x/src/x.rs", text), [])
        self.assertEqual(lines("rust/netvfs-x/src/x.rs", text), [4])


class Cpp(unittest.TestCase):
    def test_every_kind_of_sleep_is_found(self):
        text = (
            "void tst_X::opens()\n{\n    QTest::qWait(100);\n    QTest::qSleep(5);\n    QThread::msleep(2);\n"
            "    QThread::usleep(2);\n    std::this_thread::sleep_for(std::chrono::milliseconds(5));\n"
            "    std::this_thread::sleep_until(at);\n    ::sleep(1);\n    nanosleep(&t, nullptr);\n}\n"
        )
        self.assertEqual(lines(CPP, text), [3, 4, 5, 6, 7, 8, 9, 10])

    def test_a_wait_on_a_condition_is_no_sleep(self):
        text = (
            "void tst_X::opens()\n{\n    QTRY_COMPARE(spy.count(), 1);\n    QVERIFY(spy.wait(5000));\n"
            "    QVERIFY(TestWait::waitUntil([&]() { return done.load(); }));\n    future.waitForFinished();\n"
            "    fallAsleep(1);\n}\n"
        )
        self.assertEqual(lines(CPP, text), [])

    def test_a_function_named_for_what_must_not_happen_may_sleep(self):
        for name in ("nothingIsSentTwice", "tst_X::neverConnects", "staysBlocked", "cancelDelayed", "stalledServer"):
            self.assertEqual(lines(CPP, f"void {name}()\n{{\n    QTest::qWait(100);\n}}\n"), [], name)

    def test_a_word_inside_another_word_names_nothing(self):
        for name in ("notesOpen", "tst_X::settle", "waitExit", "slowestPath"):
            self.assertEqual(lines(CPP, f"void {name}()\n{{\n    QTest::qWait(100);\n}}\n"), [3], name)

    def test_a_lambda_or_a_branch_has_no_name_to_go_by(self):
        text = (
            "void tst_X::opens()\n{\n    std::thread canceler([&]() {\n        QThread::msleep(200);\n    });\n"
            "    if (neverSeen()) {\n        QTest::qWait(1);\n    }\n    while (staysOpen()) {\n"
            "        QTest::qWait(1);\n    }\n}\n"
        )
        self.assertEqual(lines(CPP, text), [4, 7, 10])

    def test_a_branch_or_a_loop_keeps_the_name_of_its_function(self):
        for block in ("if (ready) {", "while (ready) {", "for (int i = 0; i < 3; ++i) {", "switch (kind) {"):
            text = f"void staysBlocked()\n{{\n    {block}\n        QTest::qWait(100);\n    }}\n}}\n"
            self.assertEqual(lines(CPP, text), [], block)

    def test_a_call_inside_a_call_names_nothing_after_it(self):
        text = (
            "void tst_X::opens()\n{\n    QVERIFY(staysOpen());\n    std::thread canceler([&]() {\n"
            "        QThread::msleep(200);\n    });\n}\n"
        )
        self.assertEqual(lines(CPP, text), [5])

    def test_a_const_member_and_a_declaration(self):
        member = "struct Outcome {\n    bool staysEmpty(int ms) const\n    {\n        QTest::qWait(ms);\n        return true;\n    }\n};\n"
        declared = "bool staysEmpty(int ms);\n\nvoid opens()\n{\n    QTest::qWait(5);\n}\n"
        self.assertEqual(lines(CPP, member), [])
        self.assertEqual(lines(CPP, declared), [5])

    def test_strings_and_comments_are_no_sleep(self):
        text = 'void opens()\n{\n    exec("sleep 0.1; qWait(1)");\n    // QTest::qWait(1);\n    /* msleep(2) */\n}\n'
        self.assertEqual(lines(CPP, text), [])

    def test_only_test_code_is_checked(self):
        text = "void opens()\n{\n    QThread::msleep(2);\n}\n"
        self.assertEqual(lines("src/core/x.cpp", text), [])
        self.assertEqual(lines("tests/common/x.h", text), [3])
        self.assertEqual(lines("tests/interop/sftp/tst_x.cpp", text), [3])
        for path in (tw.HELPERS[2],) + tw.SIMULATORS[2:]:
            self.assertEqual(lines(path, text), [], path)


class Words(unittest.TestCase):
    def test_names_split_at_underscores_and_capitals(self):
        self.assertEqual(tw.words("a_poke_tries_nothing"), {"a", "poke", "tries", "nothing"})
        self.assertEqual(tw.words("linksOf2FilesNeverCome"), {"links", "of2", "files", "never", "come"})

    def test_other_formats_are_unchecked(self):
        self.assertEqual(lines("tools/x.py", "time.sleep(1)\n"), [])
        self.assertEqual(lines("tests/unit/qml/tst_x.qml", "function f() {\n    wait(5)\n}\n"), [])
        self.assertIsNone(tw.language("Makefile"))


class Run(unittest.TestCase):
    def setUp(self):
        self.before = os.getcwd()
        self.repo = tempfile.TemporaryDirectory()
        os.chdir(self.repo.name)
        subprocess.run(["git", "init", "-q"], check=True)

    def tearDown(self):
        os.chdir(self.before)
        self.repo.cleanup()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        subprocess.run(["git", "add", path], check=True)

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = tw.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_a_clean_tree_passes_in_silence(self):
        self.write(TEST, "fn opens() {\n    wait::eventually();\n}\n")
        self.write("tools/x.py", "time.sleep(1)\n")
        with open("x.png", "wb") as f:
            f.write(b"\x89PNG\xff\xfe")
        subprocess.run(["git", "add", "x.png"], check=True)
        self.assertEqual(self.run_main([]), (0, "", ""))

    def test_a_sleep_fails_and_names_its_place(self):
        self.write(TEST, "fn opens() {\n    let x = 1;\n    sleep(D);\n}\n")
        self.write(CPP, "void opens()\n{\n    QTest::qWait(100);\n}\n")
        status, out, err = self.run_main([])
        self.assertEqual(status, 1)
        self.assertEqual(out, f"{TEST}:3: sleep(D);\n{CPP}:3: QTest::qWait(100);\n")
        self.assertIn("2 sleep(s)", err)
        self.assertIn(tw.HELPERS[0], err)
        self.assertIn(tw.HELPERS[2], err)

    def test_named_files_alone_are_checked(self):
        self.write(TEST, "fn opens() {\n    sleep(D);\n}\n")
        self.write(CPP, "void opens()\n{\n    QTest::qWait(100);\n}\n")
        status, out, _ = self.run_main([CPP])
        self.assertEqual((status, out), (1, f"{CPP}:3: QTest::qWait(100);\n"))
        self.assertEqual(self.run_main(["tools/x.py"]), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
