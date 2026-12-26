# gh repo-audit

A [GitHub CLI](https://cli.github.com) extension that finds what is quietly broken across **all** your
repositories, in one command:

- scheduled workflows GitHub **switched off** after 60 days without activity;
- workflows whose latest run on the default branch **failed**, including scheduled ones nobody watches;
- **retired** actions (`upload-artifact@v3`, `cache@v2`...) and **retired runners** (`ubuntu-20.04`,
  `windows-2019`, `macos-13`...), which make jobs fail;
- **script injection**: `${{ github.event.issue.title }}` and similar pasted into `run:`, which lets anyone
  who opens an issue run commands with your token;
- `pull_request_target` workflows that check out the pull request's code;
- actions several majors behind their latest release (looked up live);
- open **Dependabot alerts**, or alerts switched off in repositories that have dependencies;
- Dependabot or Renovate PRs left open for weeks, stale PRs and branches;
- public repositories with no license, README, description, topics or branch protection.

Every finding comes with the command or link that fixes it.

```text
$ gh repo-audit -R you/firmware
Auditing 1 repositories...
you/firmware
  ERROR  `actions/upload-artifact@v3` has been retired by GitHub; steps using it fail.  [.github/workflows/main.yml:34]
         fix: Update to `actions/upload-artifact@v7`.
  ERROR  `actions/download-artifact@v2` has been retired by GitHub; steps using it fail.  [.github/workflows/main.yml:44]
         fix: Update to `actions/download-artifact@v8`.
  WARN   `actions/checkout@v2` is 5 major versions behind (latest v7.0.1); old majors stop getting fixes and runtime updates.  [.github/workflows/component.yml:10]
         fix: Update to `actions/checkout@v7` after reading its release notes.
  WARN   `actions/checkout@v4` is 3 major versions behind (latest v7.0.1); old majors stop getting fixes and runtime updates.  [.github/workflows/main.yml:19]
         fix: Update to `actions/checkout@v7` after reading its release notes.
  INFO   No push for 1035 days. Archive it if it is finished.
         fix: gh repo archive you/firmware
  INFO   Default branch master has no protection rule or ruleset: force pushes and deletion are allowed.
         fix: https://github.com/you/firmware/settings/rules
  ...

1 repositories audited: 2 error(s), 2 warning(s), 4 note(s). 0 with nothing to report.
```

(A real run on a public repository, renamed.) Without `-R` it audits every repository you own.

## Install

```sh
gh extension install jorgeafonsoblandez/gh-repo-audit
```

Needs `gh` (logged in with `gh auth login`) and Python 3.10 or newer. No other dependencies, no token to set up:
it uses your `gh` login.

## Use

```sh
gh repo-audit                       # every repository you own
gh repo-audit my-org                # an organization
gh repo-audit -R owner/name         # one repository
gh repo-audit --min-severity warn   # hide notes
gh repo-audit --only workflow_disabled,workflow_failing
gh repo-audit --format md > audit.md        # also json, csv, sarif
```

| Option | Meaning |
|---|---|
| `--forks`, `--archived` | Include forks and archived repositories (skipped by default) |
| `--public-only` | Skip private repositories |
| `--stale-days N` | Branch age that counts as stale (default 180) |
| `--pr-days N` | Pull request age that counts as stale (default 30) |
| `--no-version-check` | Skip the live lookup of each action's latest release |
| `--baseline FILE` | Show (and fail on) only findings missing from an earlier `--format json` report |
| `--fail-on error\|warn\|info\|never` | Exit 1 when a finding at that level exists (default `error`) |

### Only new findings (baseline)

Save a report once, then compare later runs against it, for example in a weekly job:

```
gh repo-audit --format json --fail-on never > baseline.json
gh repo-audit --baseline baseline.json          # lists and fails on new findings only
```

Findings are matched by repository, check and file, so a changing age such as "3 days ago" does not make an
old finding look new. Refresh `baseline.json` when you accept the current state.

### Code scanning (SARIF)

`--format sarif` writes SARIF 2.1.0, one run per repository, so findings can show up under a repository's
Security tab. Code scanning takes one repository per upload, so audit one with `-R`:

```sh
gh repo-audit -R owner/name --format sarif --fail-on never > audit.sarif
gh api repos/owner/name/code-scanning/sarifs -f commit_sha="$(git rev-parse HEAD)" -f ref=refs/heads/main \
  -f sarif="$(gzip -c audit.sarif | base64 -w0)"
```

(or use `github/codeql-action/upload-sarif` in a workflow). A finding about a file points at that file and line;
a finding about the repository as a whole (no license, no description, stale branches) points at `README.md`.
Levels: error → error, warn → warning, info → note.

It reads only. It never changes a repository; the `fix:` lines are for you to run.

## Checks

| Check | Level | What it means |
|---|---|---|
| `workflow_disabled` | error | GitHub disabled a scheduled workflow after 60 days without activity |
| `workflow_failing` | error | Latest completed run of an active workflow on the default branch failed |
| `checks_failing` | error | Status checks on the default branch's latest commit fail (non-Actions CI) |
| `retired_action` | error | Action version GitHub has shut down |
| `retired_runner` | error | `runs-on` image GitHub has removed |
| `script_injection` | error | Untrusted event text expanded inside `run:` or `github-script` |
| `pr_target_checkout` | error | `pull_request_target` checks out the PR head |
| `dependabot_alerts` | error / warn | Open alerts; error when any is critical or high |
| `outdated_action` | warn / info | Behind the action's latest major: warn at 2+, note at 1. SHA-pinned actions are skipped |
| `write_all_permissions` | warn | `permissions: write-all` in a workflow |
| `mutable_action_ref` | warn | `uses: owner/action@main` (a branch, not a tag or SHA) |
| `unpinned_action` | info | Third-party action (not `actions/*` or `github/*`) pinned to a tag instead of a commit SHA |
| `deprecated_command` | warn | `::set-output` / `::save-state` |
| `stale_dependency_prs` | warn | Dependabot or Renovate PRs open longer than `--pr-days` |
| `no_license` | warn | Public repository with no license |
| `no_readme` | warn | No README at the top level |
| `no_permissions` | info | Workflow without a `permissions:` block |
| `dependabot_off` | info | Alerts off in a repository with a dependency manifest |
| `stale_prs`, `stale_branches` | info | Old pull requests and branches |
| `no_description`, `no_topics`, `unprotected_branch`, `inactive` | info | Housekeeping for public repositories |

Data you cannot see is skipped rather than guessed: auditing someone else's repositories shows no Dependabot
results, and organization-level rulesets are not counted as branch protection.

## Run it every week

[`examples/weekly-audit.yml`](examples/weekly-audit.yml) runs the audit every Monday in GitHub Actions and keeps a
single issue up to date with the Markdown report.

## How it works

One GraphQL query per 10 repositories reads metadata, workflow files, alerts, pull requests and branches. Then
one REST call per repository with workflows reads their state and latest runs, and one call per distinct action
finds its latest release. Nine repositories take about 6 seconds.

## Development

```sh
python -m unittest discover -s tests
ruff check --line-length 120 --select E,F,W,I,B,UP --target-version py310 .
```

## License

MIT
