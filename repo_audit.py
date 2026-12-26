#!/usr/bin/env python3
"""gh repo-audit: find what is quietly broken across all your GitHub repositories.

Uses the GitHub CLI's login (`gh api`), so there is no token to manage. Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

__version__ = "1.0.0"

SEVERITIES = ("error", "warn", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

REPO_FIELDS = """
  nameWithOwner url isPrivate isFork isArchived description pushedAt
  licenseInfo { spdxId }
  repositoryTopics(first: 1) { totalCount }
  hasVulnerabilityAlertsEnabled
  defaultBranchRef {
    name
    branchProtectionRule { id }
    target { ... on Commit { statusCheckRollup { state } } }
  }
  rulesets(first: 1) { totalCount }
  root: object(expression: "HEAD:") { ... on Tree { entries { name type } } }
  workflows: object(expression: "HEAD:.github/workflows") {
    ... on Tree { entries { name object { ... on Blob { text isBinary } } } }
  }
  vulnerabilityAlerts(states: OPEN, first: 100) {
    totalCount
    nodes { securityVulnerability { severity package { name } } }
  }
  pullRequests(states: OPEN, first: 50, orderBy: {field: CREATED_AT, direction: ASC}) {
    totalCount
    nodes { number title createdAt author { login } }
  }
  refs(refPrefix: "refs/heads/", first: 100) {
    totalCount
    nodes { name target { ... on Commit { committedDate } } }
  }
"""

OWNER_QUERY = """
query($owner: String!, $cursor: String) {
  repositoryOwner(login: $owner) {
    repositories(first: 10, after: $cursor, ownerAffiliations: OWNER,
                 orderBy: {field: PUSHED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { REPO_FIELDS }
    }
  }
}
""".replace("REPO_FIELDS", REPO_FIELDS)

REPO_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { REPO_FIELDS }
}
""".replace("REPO_FIELDS", REPO_FIELDS)

# Action versions GitHub has retired: workflows that use them fail.
# https://github.blog/changelog/2024-04-16-deprecation-notice-v3-of-the-artifact-actions/
# https://github.blog/changelog/2024-09-16-notice-of-upcoming-deprecations-and-changes-in-github-actions-services/
RETIRED_ACTIONS = {
    "actions/upload-artifact": {1, 2, 3},
    "actions/download-artifact": {1, 2, 3},
    "actions/cache": {1, 2},
}

# Hosted runner images GitHub has retired: jobs that ask for them never start.
RETIRED_RUNNERS = {
    "ubuntu-16.04", "ubuntu-18.04", "ubuntu-20.04",
    "windows-2016", "windows-2019",
    "macos-10.15", "macos-11", "macos-12", "macos-13",
}

# Expressions an outsider controls. Put inside `run:` they let a pull request title run shell commands.
# https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
UNTRUSTED = re.compile(
    r"github\.(?:head_ref"
    r"|event\.(?:issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))"
    r"|comment\.body|review\.body|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.(?:name|email))"
    r"|commits\b[^}]*\.(?:message|author)"
    r"|pages\b[^}]*\.page_name"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.message)))"
)
EXPR = re.compile(r"\$\{\{(.*?)\}\}")
USES = re.compile(r"""^\s*(?:-\s+)?uses:\s*['"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(/[^@\s'"]*)?@([^\s'"#]+)""")
RUNS_ON = re.compile(r"""^\s*(?:-\s+)?runs-on:\s*(.+?)\s*(?:#.*)?$""")
BLOCK_KEY = re.compile(r"^(\s*)(-\s+)?(run|script):\s*(.*)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
MAJOR = re.compile(r"^v?(\d+)(?:[.\-].*)?$")
WRITE_ALL = re.compile(r"^\s*permissions\s*:\s*['\"]?write-all['\"]?\s*(?:#.*)?$")
FIRST_PARTY = {"actions", "github"}
MUTABLE_REFS = {"main", "master", "develop", "dev", "trunk", "latest", "head", "stable", "release"}
PR_HEAD_REF = re.compile(r"\bref:\s*.*?(github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/)")


@dataclass
class Finding:
    repo: str
    severity: str
    check: str
    message: str
    fix: str = ""
    where: str = ""


class GhError(RuntimeError):
    pass


def gh_json(args: list[str], allow_errors: bool = False):
    """Run `gh api ...` and return parsed JSON. GraphQL partial errors are tolerated when allow_errors."""
    proc = subprocess.run(["gh", "api", *args], capture_output=True, text=True, encoding="utf-8")
    out = proc.stdout.strip()
    if proc.returncode != 0 and not (allow_errors and out.startswith("{")):
        raise GhError((proc.stderr or out).strip() or f"gh api {' '.join(args)} failed")
    return json.loads(out) if out else None


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_ago(value: str | None, now: datetime) -> int | None:
    t = parse_time(value)
    return None if t is None else (now - t).days


def ago(days: int | None) -> str:
    if days is None:
        return "at an unknown time"
    if days <= 0:
        return "today"
    if days == 1:
        return "yesterday"
    return f"{days} days ago"


# ---------------------------------------------------------------- workflow files


def code_blocks(text: str):
    """Yield (line_no, line) for every line that is part of a `run:` or `script:` value."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = BLOCK_KEY.match(lines[i])
        if not m:
            i += 1
            continue
        indent = len(m.group(1)) + len(m.group(2) or "")
        rest = m.group(4).strip()
        if rest and rest[0] not in "|>":
            yield i + 1, lines[i]
            i += 1
            continue
        i += 1
        while i < len(lines):
            line = lines[i]
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            yield i + 1, line
            i += 1


def lint_workflow(path: str, text: str) -> list[tuple[str, str, str, str]]:
    """Problems in one workflow file, as (severity, check, message, where)."""
    out = []
    for no, line in code_blocks(text):
        for expr in EXPR.findall(line):
            if UNTRUSTED.search(expr):
                out.append((
                    "error", "script_injection",
                    f"`${{{{{expr.strip()}}}}}` is pasted into a script, so anyone who can open an issue or a "
                    "pull request can run commands. Pass it through `env:` and use the variable instead.",
                    f"{path}:{no}",
                ))
    if re.search(r"^\s*pull_request_target\s*:|[\[\s,]pull_request_target[\],\s]|on:\s*pull_request_target",
                 text, re.M):
        for no, line in enumerate(text.splitlines(), 1):
            if PR_HEAD_REF.search(line):
                out.append((
                    "error", "pr_target_checkout",
                    "`pull_request_target` checks out the pull request's code while holding repository secrets "
                    "and a write token. Use `pull_request`, or do not run the checked-out code.",
                    f"{path}:{no}",
                ))
                break
    for no, line in enumerate(text.splitlines(), 1):
        m = RUNS_ON.match(line)
        if m:
            for label in re.findall(r"[A-Za-z0-9_.-]+", m.group(1)):
                if label.lower() in RETIRED_RUNNERS:
                    out.append((
                        "error", "retired_runner",
                        f"Runner `{label}` has been retired by GitHub; jobs on it do not start.",
                        f"{path}:{no}",
                    ))
        if "::set-output " in line or "::save-state " in line:
            out.append((
                "warn", "deprecated_command",
                "`::set-output`/`::save-state` are deprecated. Write to `$GITHUB_OUTPUT` / `$GITHUB_STATE`.",
                f"{path}:{no}",
            ))
    for no, line in enumerate(text.splitlines(), 1):
        if WRITE_ALL.match(line):
            out.append((
                "warn", "write_all_permissions",
                "`permissions: write-all` gives every job a token that can write to the whole repository. "
                "Use `contents: read` and grant only the scopes each job needs.",
                f"{path}:{no}",
            ))
    for action, ref, where in action_refs(path, text):
        if ref.lower() in MUTABLE_REFS:
            out.append((
                "warn", "mutable_action_ref",
                f"`{action}@{ref}` follows a branch, so whatever is pushed there next runs in your workflow "
                "with your token. Pin a release tag or a full commit SHA.",
                where,
            ))
        elif not SHA.match(ref) and action.split("/")[0].lower() not in FIRST_PARTY:
            out.append((
                "info", "unpinned_action",
                f"`{action}@{ref}` is a tag, and tags can be moved. For third-party actions pin the full commit SHA "
                f"(keep the tag in a comment).",
                where,
            ))
    if not re.search(r"^\s*permissions\s*:", text, re.M):
        out.append((
            "info", "no_permissions",
            "No `permissions:` block, so GITHUB_TOKEN gets the repository default, which may be read-write. "
            "Add `permissions: contents: read` and widen per job where needed.",
            path,
        ))
    return out


def action_refs(path: str, text: str):
    """Yield (action, ref, where) for each `uses: owner/repo@ref` in a workflow."""
    for no, line in enumerate(text.splitlines(), 1):
        m = USES.match(line)
        if m:
            yield m.group(1), m.group(3), f"{path}:{no}"


def major_of(ref: str) -> int | None:
    m = MAJOR.match(ref)
    return int(m.group(1)) if m else None


def version_findings(repo: str, refs, latest: dict[str, str | None]) -> list[Finding]:
    """Retired action versions (error), and actions behind their latest major: one finding per action and ref."""
    out = []
    groups: dict[tuple[str, str], list[str]] = {}
    for action, ref, where in refs:
        groups.setdefault((action, ref), []).append(where)
    for (action, ref), places in groups.items():
        key = action.lower()
        major = major_of(ref)
        where = places[0] + (f" (+{len(places) - 1} more)" if len(places) > 1 else "")
        newest_tag = latest.get(key)
        if key in RETIRED_ACTIONS and major in RETIRED_ACTIONS[key]:
            out.append(Finding(repo, "error", "retired_action",
                               f"`{action}@{ref}` has been retired by GitHub; steps using it fail.",
                               f"Update to `{action}@v{major_of(newest_tag)}`." if major_of(newest_tag or "")
                               else "Update to the latest major version.", where))
            continue
        if major is None or SHA.match(ref):
            continue
        newest = major_of(newest_tag or "")
        if newest is not None and newest > major:
            behind = newest - major
            out.append(Finding(repo, "warn" if behind >= 2 else "info", "outdated_action",
                               f"`{action}@{ref}` is {behind} major version{'s' if behind > 1 else ''} behind "
                               f"(latest {newest_tag}); old majors stop getting fixes and runtime updates.",
                               f"Update to `{action}@v{newest}` after reading its release notes.", where))
    return out


# ---------------------------------------------------------------- repository checks

MANIFESTS = re.compile(
    r"^(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|pipfile|setup\.py|poetry\.lock|go\.mod|cargo\.toml"
    r"|gemfile|composer\.json|pom\.xml|build\.gradle(\.kts)?|.+\.csproj|packages\.config|pubspec\.yaml|mix\.exs"
    r"|package\.swift|podfile|deno\.json|bun\.lockb?|uv\.lock)$", re.I)


def has_manifest(repo: dict) -> bool:
    """A dependency file at the top level: only then do Dependabot alerts have something to watch."""
    entries = (repo.get("root") or {}).get("entries") or []
    return any(e["type"] == "blob" and MANIFESTS.match(e["name"]) for e in entries)



def repo_findings(repo: dict, actions: dict, now: datetime, stale_days: int, pr_days: int) -> list[Finding]:
    """Everything wrong with one repository, from the GraphQL data plus the Actions REST data."""
    name = repo["nameWithOwner"]
    public = not repo["isPrivate"]
    out: list[Finding] = []

    def add(sev, check, msg, fix="", where=""):
        out.append(Finding(name, sev, check, msg, fix, where))

    default = (repo.get("defaultBranchRef") or {}).get("name")
    if not default:
        add("info", "empty_repo", "Repository has no commits.")
        return out

    # Actions: disabled schedules and failing workflows.
    for wf in actions.get("workflows", []):
        if wf.get("state") == "disabled_inactivity":
            add("error", "workflow_disabled",
                f"GitHub switched off workflow \"{wf['name']}\" after 60 days without repository activity; "
                "its schedule no longer runs.",
                f"gh workflow enable {wf['id']} -R {name}", wf.get("path", ""))
    for run in actions.get("failing", []):
        add("error", "workflow_failing",
            f"Latest run of \"{run['name']}\" on {default} failed ({run['conclusion']}, "
            f"{ago(days_ago(run.get('updated_at'), now))}).", run.get("html_url", ""), run.get("path", ""))
    rollup = (((repo["defaultBranchRef"].get("target") or {}).get("statusCheckRollup")) or {}).get("state")
    if rollup in ("FAILURE", "ERROR") and not actions.get("failing"):
        add("error", "checks_failing", f"Status checks on the latest commit of {default} are failing.",
            repo["url"] + f"/commits/{default}")
    if actions.get("error"):
        add("info", "actions_unreadable", f"Could not read Actions data: {actions['error']}")

    # Workflow files.
    files = (repo.get("workflows") or {}).get("entries") or []
    for entry in files:
        if not re.search(r"\.ya?ml$", entry["name"]):
            continue
        blob = entry.get("object") or {}
        if blob.get("isBinary") or blob.get("text") is None:
            continue
        path = f".github/workflows/{entry['name']}"
        for sev, check, msg, where in lint_workflow(path, blob["text"]):
            add(sev, check, msg, where=where)
    out.extend(version_findings(name, actions.get("refs", []), actions.get("latest", {})))

    # Dependabot.
    alerts = repo.get("vulnerabilityAlerts")
    if alerts and alerts["totalCount"]:
        sev = Counter(n["securityVulnerability"]["severity"].lower() for n in alerts["nodes"])
        pkgs = sorted({n["securityVulnerability"]["package"]["name"] for n in alerts["nodes"]})
        parts = ", ".join(f"{sev[s]} {s}" for s in ("critical", "high", "moderate", "low") if sev[s])
        level = "error" if sev["critical"] or sev["high"] else "warn"
        shown = ", ".join(pkgs[:6]) + (f" and {len(pkgs) - 6} more" if len(pkgs) > 6 else "")
        add(level, "dependabot_alerts", f"{alerts['totalCount']} open Dependabot alert(s): {parts}. Packages: {shown}.",
            repo["url"] + "/security/dependabot")
    elif repo.get("hasVulnerabilityAlertsEnabled") is False and not repo["isArchived"] and has_manifest(repo):
        add("info", "dependabot_off", "Dependabot alerts are off, so vulnerable dependencies go unnoticed.",
            f"gh api -X PUT repos/{name}/vulnerability-alerts")

    # Pull requests.
    prs = (repo.get("pullRequests") or {}).get("nodes") or []
    old = [p for p in prs if (days_ago(p["createdAt"], now) or 0) > pr_days]
    bots = [p for p in old if ((p.get("author") or {}).get("login") or "").startswith(("dependabot", "renovate"))]
    if bots:
        add("warn", "stale_dependency_prs",
            f"{len(bots)} dependency update PR(s) open more than {pr_days} days, oldest #{bots[0]['number']} "
            f"({ago(days_ago(bots[0]['createdAt'], now))}).", repo["url"] + "/pulls")
    humans = [p for p in old if p not in bots]
    if humans:
        add("info", "stale_prs", f"{len(humans)} pull request(s) open more than {pr_days} days, oldest "
            f"#{humans[0]['number']} \"{humans[0]['title'][:60]}\".", repo["url"] + "/pulls")

    # Branches.
    stale = []
    for ref in (repo.get("refs") or {}).get("nodes") or []:
        if ref["name"] == default:
            continue
        d = days_ago((ref.get("target") or {}).get("committedDate"), now)
        if d is not None and d > stale_days:
            stale.append((d, ref["name"]))
    if stale:
        stale.sort(reverse=True)
        names = ", ".join(n for _, n in stale[:5]) + (f" and {len(stale) - 5} more" if len(stale) > 5 else "")
        add("info", "stale_branches", f"{len(stale)} branch(es) with no commits for over {stale_days} days: {names}.",
            f"gh api -X DELETE repos/{name}/git/refs/heads/<branch>")

    # Basics.
    root = {e["name"].lower() for e in ((repo.get("root") or {}).get("entries") or [])}
    if root and not any(n.startswith("readme") for n in root):
        add("warn", "no_readme", "No README at the top level, so visitors see a bare file list.")
    if public and not repo.get("licenseInfo"):
        add("warn", "no_license", "Public repository without a license: by default nobody may reuse the code.",
            repo["url"] + "/community/license/new")
    if not (repo.get("description") or "").strip():
        add("info", "no_description", "No description, so it shows up blank in lists and search.",
            f"gh repo edit {name} --description \"...\"")
    if public and not repo["repositoryTopics"]["totalCount"]:
        add("info", "no_topics", "No topics; topics make the repository findable in GitHub search.",
            f"gh repo edit {name} --add-topic <topic>")
    if public and not repo["defaultBranchRef"].get("branchProtectionRule") and not repo["rulesets"]["totalCount"]:
        add("info", "unprotected_branch",
            f"Default branch {default} has no protection rule or ruleset: force pushes and deletion are allowed.",
            repo["url"] + "/settings/rules")
    idle = days_ago(repo.get("pushedAt"), now)
    if idle is not None and idle > 365:
        add("info", "inactive", f"No push for {idle} days. Archive it if it is finished.",
            f"gh repo archive {name}")
    return out


# ---------------------------------------------------------------- data gathering


def fetch_repos(owner: str | None, repo: str | None) -> list[dict]:
    if repo:
        o, _, n = repo.partition("/")
        data = gh_json(["graphql", "-F", f"owner={o}", "-F", f"name={n}", "-f", f"query={REPO_QUERY}"],
                       allow_errors=True)
        node = (data.get("data") or {}).get("repository")
        if not node:
            raise GhError(f"Repository {repo} not found or not visible: {data.get('errors')}")
        return [node]
    repos, cursor = [], None
    while True:
        args = ["graphql", "-F", f"owner={owner}", "-f", f"query={OWNER_QUERY}"]
        if cursor:
            args += ["-F", f"cursor={cursor}"]
        data = gh_json(args, allow_errors=True)
        owner_data = (data.get("data") or {}).get("repositoryOwner")
        if owner_data is None:
            raise GhError(f"Owner {owner} not found: {data.get('errors')}")
        page = owner_data["repositories"]
        repos += [n for n in page["nodes"] if n]
        if not page["pageInfo"]["hasNextPage"]:
            return repos
        cursor = page["pageInfo"]["endCursor"]


def fetch_actions(repo: dict) -> dict:
    """Workflow states and the latest default-branch run of each workflow."""
    name = repo["nameWithOwner"]
    default = (repo.get("defaultBranchRef") or {}).get("name")
    result: dict = {"workflows": [], "failing": []}
    if not default or not (repo.get("workflows") or {}).get("entries"):
        return result
    try:
        wfs = gh_json([f"repos/{name}/actions/workflows?per_page=100"])["workflows"]
        result["workflows"] = wfs
        active = {w["id"]: w for w in wfs if w["state"] == "active"}
        runs = gh_json([f"repos/{name}/actions/runs?branch={default}&per_page=100&exclude_pull_requests=true"])
        seen = set()
        for run in runs.get("workflow_runs", []):
            wid = run["workflow_id"]
            if wid in seen or wid not in active or run["status"] != "completed":
                continue
            seen.add(wid)
            if run["conclusion"] in ("failure", "timed_out", "startup_failure"):
                run["path"] = active[wid].get("path", "")
                result["failing"].append(run)
    except GhError as exc:
        result["error"] = str(exc).splitlines()[0][:200]
    return result


def latest_major_tags(actions: set[str]) -> dict[str, str | None]:
    def one(action):
        try:
            tag = gh_json([f"repos/{action}/releases/latest"])["tag_name"]
        except (GhError, KeyError, TypeError):
            tag = None
        return action, tag

    with ThreadPoolExecutor(8) as pool:
        return dict(pool.map(one, sorted(actions)))


def audit(repos: list[dict], now: datetime, stale_days=180, pr_days=30, check_versions=True,
          actions_fetcher=fetch_actions, tags_fetcher=latest_major_tags) -> list[Finding]:
    with ThreadPoolExecutor(8) as pool:
        actions = list(pool.map(actions_fetcher, repos))
    refs_by_repo = []
    used: set[str] = set()
    for repo in repos:
        refs = []
        for entry in (repo.get("workflows") or {}).get("entries") or []:
            text = (entry.get("object") or {}).get("text")
            if text and re.search(r"\.ya?ml$", entry["name"]):
                refs += list(action_refs(f".github/workflows/{entry['name']}", text))
        refs_by_repo.append(refs)
        used |= {a.lower() for a, _, _ in refs}
    latest = tags_fetcher(used) if check_versions and used else {}
    findings = []
    for repo, act, refs in zip(repos, actions, refs_by_repo, strict=True):
        act = {**act, "refs": refs, "latest": latest}
        findings += repo_findings(repo, act, now, stale_days, pr_days)
    return findings


# ---------------------------------------------------------------- output


def color(text: str, sev: str, enabled: bool) -> str:
    if not enabled:
        return text
    code = {"error": "31;1", "warn": "33", "info": "36"}[sev]
    return f"\033[{code}m{text}\033[0m"


def render_text(findings: list[Finding], repos: list[dict], use_color: bool) -> str:
    lines = []
    by_repo: dict[str, list[Finding]] = {}
    for f in findings:
        by_repo.setdefault(f.repo, []).append(f)
    for repo in repos:
        items = sorted(by_repo.get(repo["nameWithOwner"], []), key=lambda f: (RANK[f.severity], f.check))
        if not items:
            continue
        tag = " (private)" if repo["isPrivate"] else ""
        lines.append(f"\n{repo['nameWithOwner']}{tag}")
        for f in items:
            label = color(f"{f.severity.upper():5}", f.severity, use_color)
            where = f"  [{f.where}]" if f.where else ""
            lines.append(f"  {label}  {f.message}{where}")
            if f.fix:
                lines.append(f"         fix: {f.fix}")
    lines.append("")
    lines.append(summary(findings, repos))
    return "\n".join(lines).lstrip("\n")


def summary(findings: list[Finding], repos: list[dict]) -> str:
    c = Counter(f.severity for f in findings)
    clean = len(repos) - len({f.repo for f in findings})
    return (f"{len(repos)} repositories audited: {c['error']} error(s), {c['warn']} warning(s), "
            f"{c['info']} note(s). {clean} with nothing to report.")


def render_md(findings: list[Finding], repos: list[dict]) -> str:
    def cell(s):
        return s.replace("|", "\\|").replace("\n", " ")

    lines = ["# Repository audit", "", summary(findings, repos), ""]
    icons = {"error": "🔴", "warn": "🟡", "info": "🔵"}
    by_repo: dict[str, list[Finding]] = {}
    for f in findings:
        by_repo.setdefault(f.repo, []).append(f)
    for repo in repos:
        items = sorted(by_repo.get(repo["nameWithOwner"], []), key=lambda f: (RANK[f.severity], f.check))
        if not items:
            continue
        lines += [f"## [{repo['nameWithOwner']}]({repo['url']})", "",
                  "| | Check | Finding | Fix |", "|---|---|---|---|"]
        for f in items:
            msg = f.message + (f" `{f.where}`" if f.where else "")
            lines.append(f"| {icons[f.severity]} | {f.check} | {cell(msg)} | {cell(f.fix)} |")
        lines.append("")
    return "\n".join(lines)


SARIF_LEVEL = {"error": "error", "warn": "warning", "info": "note"}
WHERE_FILE = re.compile(r"^(.+?):(\d+)(?: \(\+\d+ more\))?$")


def render_sarif(findings: list[Finding]) -> str:
    """SARIF 2.1.0, one run per repository (code scanning takes one repository per upload).

    A finding about a file points at it; a finding about the repository as a whole points at README.md.
    """
    runs = []
    for repo in dict.fromkeys(f.repo for f in findings):
        mine = [f for f in findings if f.repo == repo]
        rules = [{"id": c, "name": c, "shortDescription": {"text": c.replace("_", " ")}}
                 for c in dict.fromkeys(f.check for f in mine)]
        index = {r["id"]: i for i, r in enumerate(rules)}
        results = []
        for f in mine:
            m = WHERE_FILE.match(f.where)
            region = {"startLine": int(m.group(2))} if m else {"startLine": 1}
            text = f.message + (f" Fix: {f.fix}" if f.fix else "")
            results.append({
                "ruleId": f.check, "ruleIndex": index[f.check], "level": SARIF_LEVEL[f.severity],
                "message": {"text": text},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": m.group(1) if m else "README.md"}, "region": region}}],
            })
        runs.append({
            "tool": {"driver": {"name": "gh-repo-audit", "version": __version__,
                                "informationUri": "https://github.com/jorgeafonsoblandez/gh-repo-audit",
                                "rules": rules}},
            "automationDetails": {"id": f"gh-repo-audit/{repo}/"},
            "results": results,
        })
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": runs}, indent=2, ensure_ascii=False)


def load_baseline(path: str) -> Counter:
    """Count the findings in a previous `--format json` report, keyed by (repo, check, where).

    The message is left out of the key because it holds ages ("3 days ago") that change between runs."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return Counter((d["repo"], d["check"], d.get("where", "")) for d in data)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise GhError(f"cannot read baseline {path}: {exc}") from exc


def drop_baseline(findings: list[Finding], baseline: Counter) -> list[Finding]:
    """Keep only findings that are not covered by the baseline."""
    left = Counter(baseline)
    new = []
    for f in findings:
        key = (f.repo, f.check, f.where)
        if left[key] > 0:
            left[key] -= 1
        else:
            new.append(f)
    return new


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="gh repo-audit",
        description="Find what is quietly broken across your GitHub repositories: switched-off schedules, "
                    "failing workflows, retired actions and runners, injectable workflows, open security alerts, "
                    "stale PRs and branches, missing licenses.")
    p.add_argument("owner", nargs="?", help="User or organization to audit (default: you)")
    p.add_argument("-R", "--repo", help="Audit one repository, OWNER/NAME")
    p.add_argument("--forks", action="store_true", help="Include forks")
    p.add_argument("--archived", action="store_true", help="Include archived repositories")
    p.add_argument("--public-only", action="store_true", help="Skip private repositories")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="Hide findings below this level")
    p.add_argument("--only", help="Comma-separated checks to show, e.g. workflow_disabled,workflow_failing")
    p.add_argument("--stale-days", type=int, default=180, help="Branch age that counts as stale (default 180)")
    p.add_argument("--pr-days", type=int, default=30, help="PR age that counts as stale (default 30)")
    p.add_argument("--no-version-check", action="store_true", help="Do not look up the latest version of each action")
    p.add_argument("--baseline", metavar="FILE",
                   help="A previous --format json report; only findings not in it are shown and counted")
    p.add_argument("--format", choices=("text", "md", "json", "csv", "sarif"), default="text")
    p.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="error",
                   help="Exit 1 when a finding at this level or worse exists (default error)")
    p.add_argument("--version", action="version", version=f"gh-repo-audit {__version__}")
    args = p.parse_args(argv)

    try:
        baseline = load_baseline(args.baseline) if args.baseline else None
        owner = args.owner
        if not args.repo and not owner:
            owner = gh_json(["user"])["login"]
        repos = fetch_repos(owner, args.repo)
    except FileNotFoundError:
        print("gh is not installed: https://cli.github.com", file=sys.stderr)
        return 2
    except GhError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not args.repo:
        repos = [r for r in repos if (args.forks or not r["isFork"]) and (args.archived or not r["isArchived"])
                 and (not args.public_only or not r["isPrivate"])]
    if not repos:
        print("No repositories to audit.", file=sys.stderr)
        return 0

    print(f"Auditing {len(repos)} repositories...", file=sys.stderr)
    findings = audit(repos, datetime.now(timezone.utc), args.stale_days, args.pr_days, not args.no_version_check)
    findings = [f for f in findings if RANK[f.severity] <= RANK[args.min_severity]]
    if args.only:
        wanted = {c.strip() for c in args.only.split(",")}
        findings = [f for f in findings if f.check in wanted]
    if baseline is not None:
        findings = drop_baseline(findings, baseline)

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
    elif args.format == "csv":
        w = csv.DictWriter(sys.stdout, fieldnames=list(Finding.__dataclass_fields__), lineterminator="\n")
        w.writeheader()
        w.writerows(asdict(f) for f in findings)
    elif args.format == "sarif":
        print(render_sarif(findings))
    elif args.format == "md":
        print(render_md(findings, repos))
    else:
        use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render_text(findings, repos, use_color))

    if args.fail_on != "never" and any(RANK[f.severity] <= RANK[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
