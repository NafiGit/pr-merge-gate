# pr-merge-gate

Coding agents now let you review and merge pull requests from a phone. A phone screen shows a few lines at a time, so it is easy to approve a migration, a workflow edit or a deleted test without noticing it. pr-merge-gate reads the shape of a diff and answers one question before you tap approve: `phone-ok`, `laptop-review` or `block`, with reasons.

## Why phone approval needs a gate

- File lists get folded, so one `.github/workflows` change can hide among twenty source files.
- Large diffs get skimmed, not read.
- An agent's summary describes what it meant to do. The file list shows what it touched.

## Install

Needs Python 3. No packages to install, no network access.

```sh
git clone https://github.com/NafiGit/pr-merge-gate
cd pr-merge-gate
python3 pr_merge_gate.py --demo
```

## Usage

```sh
# from a branch, piped in
git diff --numstat main...HEAD | python3 pr_merge_gate.py --numstat - --ci pass

# from a file
python3 pr_merge_gate.py --numstat examples/auth-change.numstat --ci pass

# machine readable, or an HTML report
python3 pr_merge_gate.py --numstat examples/big-refactor.numstat --json
python3 pr_merge_gate.py --numstat examples/big-refactor.numstat --html report.html
```

`--ci` takes `pass`, `fail` or `unknown` (default). The tool does not look up CI itself; you or your script pass it in.

### Sample output (demo data)

`python3 pr_merge_gate.py --numstat examples/auth-change.numstat --ci pass`

```
Verdict: laptop-review
Risk score: 45/100
CI: pass   Files: 3   Lines: +86 -20

Reasons:
  +35  Sensitive path: auth (2 files)
  +10  106 changed lines (over 50)

    ADD     DEL  KIND    PATH
     46      18  source  src/auth/session.py  [auth]
      9       2  source  src/api/routes.py
     31       0  test    tests/test_session.py  [auth]
```

## Screenshots

Real HTML reports from the demo examples below. Demo data only.

![phone-ok verdict report for a small docs change](docs/phone-ok.png)

![laptop-review verdict report for an auth change](docs/laptop-review.png)

## Demo data

The files in `examples/` are invented demo data, not real pull requests. `--demo` scores the same three.

| File | CI used by `--demo` | Verdict | Score |
|---|---|---|---|
| `small-docs.numstat` | pass | phone-ok | 0 |
| `auth-change.numstat` | pass | laptop-review | 45 |
| `big-refactor.numstat` | unknown | block | 100 |

## Scoring

Points are added up and capped at 100. A score of 0 to 29 is `phone-ok`, 30 to 69 is `laptop-review`, 70 or more is `block`. Some rules also set a minimum score ("floor"), so they force a verdict however small the change is.

| Rule | Points | Floor |
|---|---|---|
| CI failed | 60 | block (70) |
| CI unknown | 10 | laptop-review (30) |
| Sensitive path, first category | 35 | laptop-review |
| Each further sensitive category | 10 | laptop-review |
| Changed lines 51 to 200 | 10 | none |
| Changed lines 201 to 400 | 20 | none |
| Changed lines 401 to 1000 | 35 | laptop-review |
| Changed lines over 1000 | 50 | laptop-review |
| 6 to 15 files | 10 | none |
| Over 15 files | 20 | laptop-review |
| Source changed, no test lines added | 20 | none |
| A test file loses 10 or more lines, net loss | 20 | laptop-review |
| 50 or more deletions, over twice the additions | 15 | none |
| Any binary file | 15 | laptop-review |

Changed lines means additions plus deletions.

A small docs-only or test-only change reaches `phone-ok` only with `--ci pass`. Without a known CI result the lowest verdict is `laptop-review`.

### Sensitive categories

Matching ignores case. Words come from splitting the path on punctuation and camelCase, so `AuthController.java` matches `auth` and `author.py` does not. For renames, both the old and new path are checked.

| Category | Matches |
|---|---|
| auth | words such as auth, oauth, login, password, session, sso, jwt, rbac, permissions |
| payment/billing | payment, billing, checkout, invoice, stripe, paypal, subscription |
| migrations/schema | migration, migrate, schema, alembic, any `.sql` file |
| ci-workflows | `.github/workflows/`, `.github/actions/`, `.circleci/`, `.gitlab-ci.yml`, `Jenkinsfile` |
| secrets/.env | `.env` files, secret, credential, key and certificate files, `.npmrc`, `.pypirc`, `.netrc` |
| infra/terraform | `infra/`, `terraform/`, `k8s/`, `helm/`, `.tf`, `.tfvars`, `.hcl`, Dockerfile, docker-compose |
| lockfile | `package-lock.json`, `yarn.lock`, `poetry.lock`, `Cargo.lock`, `go.sum` and similar |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | phone-ok (also `--demo` and `--help`) |
| 2 | laptop-review |
| 3 | block |
| 1 | usage or input error, including an empty diff |

In a script, treat only `0` from a `--numstat` run as approval.

## Tests

```sh
python3 -m unittest -v
```

## Limits

- It is a heuristic, not a security review.
- It does not read diff content. A one line backdoor in an innocently named file can score `phone-ok`.
- Path matching has false positives (a test or doc about login counts as `auth`) and false negatives (`authservice.py` is not split into words).
- Files that are neither source, test nor docs (for example most `.yml` or `.json` config) only add risk through the other rules.
- "Test lines added" does not mean the tests cover the change.

## License

MIT, see `LICENSE`.
