#!/usr/bin/env python3
"""pr-merge-gate: decide whether a PR is safe to approve from a phone.

Reads `git diff --numstat` output. Looks only at paths and line counts,
never at file contents. Standard library only, no network.
"""
import argparse
import html
import json
import re
import sys

PHONE_OK, LAPTOP, BLOCK = "phone-ok", "laptop-review", "block"
EXIT_CODES = {PHONE_OK: 0, LAPTOP: 2, BLOCK: 3}
EXIT_ERROR = 1
LAPTOP_SCORE, BLOCK_SCORE = 30, 70

SENSITIVE_WORDS = {
    "auth": {"auth", "authn", "authz", "authentication", "authorization",
             "authorisation", "oauth", "oauth2", "login", "logout", "password",
             "passwords", "session", "sessions", "sso", "saml", "jwt", "rbac",
             "permissions"},
    "payment/billing": {"payment", "payments", "billing", "checkout", "invoice",
                        "invoices", "stripe", "paypal", "subscription",
                        "subscriptions"},
    "migrations/schema": {"migration", "migrations", "migrate", "schema",
                          "schemas", "alembic"},
    "secrets/.env": {"secret", "secrets", "credential", "credentials"},
}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lock", "bun.lockb", "poetry.lock", "pipfile.lock", "uv.lock",
    "cargo.lock", "gemfile.lock", "composer.lock", "go.sum", "flake.lock",
    "podfile.lock", "package.resolved", "packages.lock.json",
}
INFRA_DIRS = {"infra", "infrastructure", "terraform", "k8s", "kubernetes", "helm"}
SECRET_SUFFIXES = (".env", ".pem", ".key", ".p12", ".pfx", ".keystore")
SECRET_NAMES = {".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519"}
SOURCE_SUFFIXES = (
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".java",
    ".kt", ".rb", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".swift",
    ".scala", ".sh", ".vue", ".svelte", ".m", ".ex", ".exs",
)
DOC_SUFFIXES = (".md", ".markdown", ".rst", ".adoc")
DOC_NAMES = {"readme", "license", "changelog", "notice", "authors", "contributing"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs"}

# Invented demo data: (name, CI status, numstat). Mirrored in examples/.
DEMOS = [
    ("small-docs", "pass",
     "12\t3\tREADME.md\n8\t0\tdocs/usage.md\n"),
    ("auth-change", "pass",
     "46\t18\tsrc/auth/session.py\n9\t2\tsrc/api/routes.py\n"
     "31\t0\ttests/test_session.py\n"),
    ("big-refactor", "unknown",
     "210\t480\tsrc/core/engine.py\n95\t310\tsrc/core/scheduler.py\n"
     "0\t220\tsrc/core/legacy_queue.py\n140\t12\tsrc/core/workers.py\n"
     "64\t0\tdb/migrations/0042_split_jobs.sql\n380\t355\tpackage-lock.json\n"
     "-\t-\tassets/architecture.png\n"),
]


class InputError(Exception):
    pass


def unquote(path):
    """Undo git's C-style quoting of unusual path names."""
    if len(path) < 2 or not (path.startswith('"') and path.endswith('"')):
        return path
    simple = {"t": "\t", "n": "\n", "r": "\r", "a": "\a", "b": "\b",
              "f": "\f", "v": "\v"}
    out = bytearray()
    for match in re.finditer(r"\\([0-7]{3})|\\(.)|([^\\]+)", path[1:-1]):
        octal, char, plain = match.groups()
        if octal:
            out.append(int(octal, 8) & 0xFF)
        else:
            out += (simple.get(char, char) if char else plain).encode()
    return out.decode("utf-8", "replace")


def split_rename(path):
    """Return (new_path, old_path or None) for numstat rename notation."""
    brace = re.match(r"^(.*)\{(.*) => (.*)\}(.*)$", path)
    if brace:
        head, old, new, tail = brace.groups()

        def join(middle):
            return (head + middle + tail).replace("//", "/").lstrip("/")

        return join(new), join(old)
    if " => " in path:
        old, new = path.split(" => ", 1)
        return unquote(new), unquote(old)
    return unquote(path), None


def parse_numstat(text):
    """Parse `git diff --numstat` text into a list of file dicts."""
    files = []
    for number, line in enumerate(text.lstrip("\ufeff").split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[2]:
            raise InputError(f"line {number}: expected additions<TAB>deletions<TAB>path")
        added, deleted, raw = parts
        binary = added == "-" and deleted == "-"
        if not binary and not all(re.fullmatch(r"[0-9]{1,12}", v) for v in (added, deleted)):
            raise InputError(f"line {number}: counts must be numbers, or '-' for both")
        path, old_path = split_rename(raw)
        files.append({
            "path": path,
            "old_path": old_path,
            "additions": 0 if binary else int(added),
            "deletions": 0 if binary else int(deleted),
            "binary": binary,
        })
    if not files:
        raise InputError("no files in numstat input (empty diff?)")
    return files


def read_input(name, stdin=None):
    """Read and parse numstat from a file, or from stdin when name is '-'."""
    if name == "-":
        stream = stdin or sys.stdin
        buffer = getattr(stream, "buffer", None)
        text = buffer.read().decode("utf-8", "replace") if buffer else stream.read()
    else:
        with open(name, encoding="utf-8", errors="replace", newline="") as handle:
            text = handle.read()
    return parse_numstat(text)


def words(path):
    """Lower-cased words in a path, split on punctuation and camelCase."""
    found = set()
    for chunk in re.split(r"[^A-Za-z0-9]+", path):
        found.add(chunk.lower())
        found.update(w.lower() for w in
                     re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+[0-9]*", chunk))
    found.discard("")
    return found


def sensitive_categories(path):
    lower = path.lower()
    segments = lower.split("/")
    name, dirs = segments[-1], set(segments[:-1])
    path_words = words(path)
    found = {cat for cat, keys in SENSITIVE_WORDS.items() if path_words & keys}
    if name.endswith(".sql"):
        found.add("migrations/schema")
    rooted = "/" + lower
    if ("/.github/workflows/" in rooted or "/.github/actions/" in rooted
            or ".circleci" in dirs or name in {".gitlab-ci.yml", "jenkinsfile"}):
        found.add("ci-workflows")
    if (name.startswith(".env.") or name in SECRET_NAMES
            or name.endswith(SECRET_SUFFIXES)):
        found.add("secrets/.env")
    if (INFRA_DIRS & dirs or name.endswith((".tf", ".tfvars", ".hcl"))
            or name.startswith(("dockerfile", "docker-compose"))):
        found.add("infra/terraform")
    if name in LOCKFILES:
        found.add("lockfile")
    return sorted(found)


def classify(path):
    """Return 'test', 'docs', 'source' or 'other'."""
    segments = path.split("/")
    name = segments[-1]
    lower = name.lower()
    dirs = {s.lower() for s in segments[:-1]}
    if lower.endswith(DOC_SUFFIXES) or lower in DOC_NAMES or (
            lower.endswith(".txt") and ("docs" in dirs or lower[:-4] in DOC_NAMES)):
        return "docs"
    if lower.endswith(SOURCE_SUFFIXES):
        if (dirs & TEST_DIRS or lower.startswith("test_")
                or re.search(r"(_test|_spec|\.test|\.spec)\.[a-z]+$", lower)
                or re.search(r"[a-z0-9](Test|Tests|Spec)\.(java|kt|cs|scala|swift|php)$", name)):
            return "test"
        return "source"
    return "other"


def verdict_for(score):
    if score >= BLOCK_SCORE:
        return BLOCK
    return LAPTOP if score >= LAPTOP_SCORE else PHONE_OK


def exit_code(verdict):
    return EXIT_CODES[verdict]


def score_diff(files, ci="unknown"):
    """Score parsed files. Returns verdict, score, reasons and per-file rows."""
    if ci not in ("pass", "fail", "unknown"):
        raise ValueError(f"bad ci status: {ci}")
    reasons, total, floor = [], 0, 0

    def add(points, text, minimum=0):
        nonlocal total, floor
        total += points
        floor = max(floor, minimum)
        reasons.append({"points": points, "text": text})

    rows = []
    for item in files:
        categories = set(sensitive_categories(item["path"]))
        if item.get("old_path"):
            categories |= set(sensitive_categories(item["old_path"]))
        rows.append(dict(item, kind=classify(item["path"]), sensitive=sorted(categories)))

    if ci == "fail":
        add(60, "CI failed", BLOCK_SCORE)
    elif ci == "unknown":
        add(10, "CI status unknown", LAPTOP_SCORE)

    hit = sorted({c for row in rows for c in row["sensitive"]})
    for index, category in enumerate(hit):
        count = sum(category in row["sensitive"] for row in rows)
        add(35 if index == 0 else 10,
            f"Sensitive path: {category} ({count} file{'s' * (count != 1)})",
            LAPTOP_SCORE)

    additions = sum(r["additions"] for r in rows)
    deletions = sum(r["deletions"] for r in rows)
    lines = additions + deletions
    for limit, points, minimum in ((1000, 50, LAPTOP_SCORE), (400, 35, LAPTOP_SCORE),
                                   (200, 20, 0), (50, 10, 0)):
        if lines > limit:
            add(points, f"{lines} changed lines (over {limit})", minimum)
            break

    if len(rows) > 15:
        add(20, f"{len(rows)} files changed (over 15)", LAPTOP_SCORE)
    elif len(rows) > 5:
        add(10, f"{len(rows)} files changed (over 5)")

    changed_source = any(r["kind"] == "source" and r["additions"] + r["deletions"]
                         for r in rows)
    if changed_source and not any(r["kind"] == "test" and r["additions"] for r in rows):
        add(20, "Source changed but no test lines added")

    if any(r["kind"] == "test" and r["deletions"] >= 10
           and r["deletions"] > r["additions"] for r in rows):
        add(20, "Test code removed (net loss in a test file)", LAPTOP_SCORE)

    if deletions >= 50 and deletions > 2 * additions:
        add(15, f"Deletion-heavy: {deletions} removed, {additions} added")

    binaries = sum(r["binary"] for r in rows)
    if binaries:
        add(15, f"{binaries} binary file{'s' * (binaries != 1)} with no readable diff",
            LAPTOP_SCORE)

    score = min(100, max(total, floor))
    if not reasons:
        add(0, "No risk rules matched and CI passed")
    return {"verdict": verdict_for(score), "score": score, "ci": ci, "reasons": reasons,
            "additions": additions, "deletions": deletions, "files": rows}


def printable(text):
    """Keep path names from injecting control characters into output."""
    return "".join(c if c.isprintable() else "?" for c in text)


def display_path(row):
    if row.get("old_path"):
        return printable(f"{row['old_path']} => {row['path']}")
    return printable(row["path"])


def format_reason(reason):
    return f"+{reason['points']:<3} {reason['text']}"


def render_text(result):
    out = [f"Verdict: {result['verdict']}",
           f"Risk score: {result['score']}/100",
           f"CI: {result['ci']}   Files: {len(result['files'])}   "
           f"Lines: +{result['additions']} -{result['deletions']}",
           "", "Reasons:"]
    out += ["  " + format_reason(r) for r in result["reasons"]]
    out += ["", f"{'ADD':>7} {'DEL':>7}  {'KIND':<6}  PATH"]
    for row in result["files"]:
        added = "-" if row["binary"] else row["additions"]
        deleted = "-" if row["binary"] else row["deletions"]
        flags = f"  [{', '.join(row['sensitive'])}]" if row["sensitive"] else ""
        out.append(f"{added:>7} {deleted:>7}  {row['kind']:<6}  {display_path(row)}{flags}")
    return "\n".join(out)


STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.5 system-ui,sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 24px}
section{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px;margin-bottom:20px}
h1{margin:4px 0;font-size:44px;line-height:1.2;color:var(--accent)}
h2{margin:0 0 12px;font-size:17px}
.muted{color:#8b949e}
.bar{height:14px;background:#30363d;border-radius:7px;overflow:hidden;margin:16px 0 8px}
.bar div{height:100%;background:var(--accent)}
ul{list-style:none;margin:0;padding:0}
li{display:flex;gap:14px;padding:4px 0}
li b{min-width:40px;color:var(--accent)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 10px;border-top:1px solid #30363d;vertical-align:top}
th{color:#8b949e;font-weight:600;border-top:0}
.path{font-family:ui-monospace,monospace;font-size:13px;overflow-wrap:anywhere}
.num{text-align:right;font-family:ui-monospace,monospace;white-space:nowrap}
.add{color:#3fb950}
.del{color:#f85149}
em{display:inline-block;font-style:normal;font-size:12px;white-space:nowrap;border:1px solid #d29922;color:#d29922;border-radius:10px;padding:0 8px;margin:0 4px 2px 0}
"""


def render_html(result):
    esc = html.escape
    color = {PHONE_OK: "#3fb950", LAPTOP: "#d29922", BLOCK: "#f85149"}[result["verdict"]]
    reasons = "\n".join(
        f'<li><b>+{r["points"]}</b><span>{esc(r["text"])}</span></li>'
        for r in result["reasons"])
    rows = []
    for row in result["files"]:
        added = "-" if row["binary"] else f"+{row['additions']}"
        deleted = "-" if row["binary"] else f"-{row['deletions']}"
        flags = "".join(f"<em>{esc(c)}</em>" for c in row["sensitive"])
        kind = row["kind"] + (" (binary)" if row["binary"] else "")
        rows.append(f'<tr><td class="path">{esc(display_path(row))}</td><td>{kind}</td>'
                    f'<td class="num add">{added}</td><td class="num del">{deleted}</td>'
                    f"<td>{flags}</td></tr>")
    table = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pr-merge-gate: {result['verdict']}</title>
<style>:root{{--accent:{color}}}{STYLE}</style>
</head>
<body>
<main>
<section>
<div class="muted">pr-merge-gate verdict</div>
<h1>{result['verdict']}</h1>
<div class="bar"><div style="width:{result['score']}%"></div></div>
<div>Risk score <b>{result['score']}/100</b></div>
<div class="muted">CI: {result['ci']} &middot; {len(result['files'])} files &middot; +{result['additions']} -{result['deletions']} lines</div>
</section>
<section>
<h2>Reasons</h2>
<ul>
{reasons}
</ul>
</section>
<section>
<h2>Files</h2>
<table>
<tr><th>Path</th><th>Kind</th><th class="num">Added</th><th class="num">Deleted</th><th>Sensitive</th></tr>
{table}
</table>
</section>
<div class="muted">Heuristic based on paths and line counts only. Not a security review.</div>
</main>
</body>
</html>
"""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse exits 2 by default, which here would mean laptop-review.
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def run_demo(as_json):
    results = [(name, score_diff(parse_numstat(text), ci)) for name, ci, text in DEMOS]
    if as_json:
        print(json.dumps([dict(r, demo=name) for name, r in results], indent=2))
        return
    print("DEMO DATA: invented examples, not real pull requests")
    for name, result in results:
        print(f"\n[demo] {name} (ci={result['ci']}): {result['verdict']} "
              f"(score {result['score']}/100)")
        for reason in result["reasons"]:
            print("    " + format_reason(reason))


def main(argv=None):
    parser = Parser(
        prog="pr_merge_gate.py",
        description="Is this PR safe to approve from a phone?",
        epilog="Exit codes: 0 phone-ok, 2 laptop-review, 3 block, 1 usage or input error.",
        allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--numstat", metavar="FILE",
                        help="git diff --numstat output, or - for stdin")
    source.add_argument("--demo", action="store_true", help="score built-in demo data")
    parser.add_argument("--ci", choices=["pass", "fail", "unknown"],
                        help="CI status (default: unknown)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--html", metavar="OUT.html", help="also write an HTML report")
    args = parser.parse_args(argv)

    if args.demo:
        if args.ci or args.html:
            parser.error("--demo cannot be combined with --ci or --html")
        run_demo(args.json)
        return 0

    try:
        result = score_diff(read_input(args.numstat), args.ci or "unknown")
        if args.html:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(render_html(result))
    except (InputError, OSError) as error:
        print(f"pr_merge_gate.py: error: {error}", file=sys.stderr)
        return EXIT_ERROR

    code = exit_code(result["verdict"])
    if args.json:
        print(json.dumps(dict(result, exit_code=code), indent=2))
    else:
        print(render_text(result))
    return code


if __name__ == "__main__":
    sys.exit(main())
