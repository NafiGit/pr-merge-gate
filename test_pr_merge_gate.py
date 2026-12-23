import io
import os
import subprocess
import sys
import tempfile
import unittest

import pr_merge_gate as gate

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "pr_merge_gate.py")


def score(text, ci="pass"):
    return gate.score_diff(gate.parse_numstat(text), ci)


def cli(*args, stdin=""):
    return subprocess.run([sys.executable, SCRIPT, *args], input=stdin,
                          capture_output=True, text=True)


class VerdictTests(unittest.TestCase):
    def test_small_docs_is_phone_ok(self):
        self.assertEqual(score("4\t1\tREADME.md\n")["verdict"], "phone-ok")

    def test_small_test_only_is_phone_ok(self):
        self.assertEqual(score("20\t0\ttests/test_x.py\n")["verdict"], "phone-ok")

    def test_unknown_ci_needs_laptop(self):
        self.assertEqual(score("1\t0\tREADME.md\n", "unknown")["verdict"], "laptop-review")

    def test_ci_fail_blocks_even_docs(self):
        result = score("1\t0\tREADME.md\n", "fail")
        self.assertEqual(result["verdict"], "block")
        self.assertGreaterEqual(result["score"], 70)

    def test_sensitive_paths_need_laptop(self):
        cases = {
            "src/auth/login.py": "auth",
            "app/AuthController.java": "auth",
            "api/billing.ts": "payment/billing",
            "db/migrations/001.py": "migrations/schema",
            "prisma/schema.prisma": "migrations/schema",
            ".github/workflows/ci.yml": "ci-workflows",
            ".env": "secrets/.env",
            ".env.production": "secrets/.env",
            "config/secrets.yml": "secrets/.env",
            "terraform/main.tf": "infra/terraform",
            "web/package-lock.json": "lockfile",
            "go.sum": "lockfile",
        }
        for path, category in cases.items():
            with self.subTest(path=path):
                result = score(f"1\t1\t{path}\n")
                self.assertIn(category, result["files"][0]["sensitive"])
                self.assertEqual(result["verdict"], "laptop-review")

    def test_lookalike_names_are_not_sensitive(self):
        for path in ("AUTHORS", "src/author.py", "docs/environment.md", "src/tokenizer.py"):
            with self.subTest(path=path):
                self.assertEqual(gate.sensitive_categories(path), [])

    def test_missing_tests_adds_points(self):
        without = score("80\t0\tsrc/a.py\n")
        with_tests = score("80\t0\tsrc/a.py\n10\t0\ttests/test_a.py\n")
        self.assertEqual(without["verdict"], "laptop-review")
        self.assertEqual(with_tests["verdict"], "phone-ok")

    def test_removing_tests_needs_laptop(self):
        self.assertEqual(score("0\t30\ttests/test_a.py\n")["verdict"], "laptop-review")

    def test_large_change_needs_laptop(self):
        self.assertEqual(score("500\t0\tREADME.md\n")["verdict"], "laptop-review")

    def test_many_files_needs_laptop(self):
        text = "".join(f"1\t0\tdocs/{i}.md\n" for i in range(16))
        self.assertEqual(score(text)["verdict"], "laptop-review")

    def test_deletion_heavy_reason(self):
        texts = [r["text"] for r in score("1\t90\tREADME.md\n")["reasons"]]
        self.assertTrue(any(t.startswith("Deletion-heavy") for t in texts))

    def test_binary_file_needs_laptop(self):
        result = score("-\t-\tassets/logo.png\n")
        self.assertTrue(result["files"][0]["binary"])
        self.assertEqual(result["verdict"], "laptop-review")

    def test_score_is_capped(self):
        text = "5000\t0\tauth/billing/migrations/.env\n-\t-\tterraform/x.bin\n"
        self.assertEqual(score(text, "fail")["score"], 100)


class ParsingTests(unittest.TestCase):
    def test_stdin_parsing(self):
        files = gate.read_input("-", stdin=io.StringIO("3\t2\ta b.py\r\n\n"))
        self.assertEqual(files[0]["path"], "a b.py")
        self.assertEqual((files[0]["additions"], files[0]["deletions"]), (3, 2))

    def test_rename_checks_old_path(self):
        for raw in ("src/{auth => misc}/x.py", "src/auth/x.py => src/x.py"):
            with self.subTest(raw=raw):
                result = score(f"0\t0\t{raw}\n")
                self.assertIn("auth", result["files"][0]["sensitive"])

    def test_brace_rename_with_empty_side(self):
        self.assertEqual(gate.split_rename("a/{ => b}/c.py"), ("a/b/c.py", "a/c.py"))

    def test_git_quoted_path(self):
        files = gate.parse_numstat('1\t0\t"caf\\303\\251.md"\n')
        self.assertEqual(files[0]["path"], "caf\u00e9.md")

    def test_bad_input_raises(self):
        for text in ("", "\n", "hello", "1\t-\ta.py", "x\t1\ta.py", "1\t1\t"):
            with self.subTest(text=text), self.assertRaises(gate.InputError):
                gate.parse_numstat(text)


class OutputTests(unittest.TestCase):
    def test_html_contains_verdict_and_escapes_paths(self):
        report = gate.render_html(score("1\t0\t<script>.py\n"))
        self.assertIn("<h1>phone-ok</h1>", report)
        self.assertIn("&lt;script&gt;.py", report)
        self.assertNotIn("<script", report)

    def test_exit_code_function(self):
        verdicts = ("phone-ok", "laptop-review", "block")
        self.assertEqual([gate.exit_code(v) for v in verdicts], [0, 2, 3])

    def test_cli_exit_codes(self):
        docs = "1\t0\ta.md\n"
        self.assertEqual(cli("--numstat", "-", "--ci", "pass", stdin=docs).returncode, 0)
        self.assertEqual(cli("--numstat", "-", stdin=docs).returncode, 2)
        self.assertEqual(cli("--numstat", "-", "--ci", "fail", stdin=docs).returncode, 3)

    def test_cli_errors_exit_one(self):
        for args in ((), ("--bogus",), ("--numstat", "/no/such/file"),
                     ("--numstat", "-"), ("--demo", "--ci", "pass")):
            with self.subTest(args=args):
                self.assertEqual(cli(*args).returncode, 1)

    def test_cli_writes_html(self):
        with tempfile.TemporaryDirectory() as folder:
            out = os.path.join(folder, "r.html")
            cli("--numstat", "-", "--ci", "fail", "--html", out, stdin="1\t0\ta.md\n")
            with open(out, encoding="utf-8") as handle:
                self.assertIn("<h1>block</h1>", handle.read())

    def test_examples_match_demo_data(self):
        expected = {"small-docs": "phone-ok", "auth-change": "laptop-review",
                    "big-refactor": "block"}
        for name, ci, text in gate.DEMOS:
            with self.subTest(name=name):
                path = os.path.join(HERE, "examples", name + ".numstat")
                result = gate.score_diff(gate.read_input(path), ci)
                self.assertEqual(result, score(text, ci))
                self.assertEqual(result["verdict"], expected[name])


if __name__ == "__main__":
    unittest.main()
