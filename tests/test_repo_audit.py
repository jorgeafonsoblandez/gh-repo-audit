import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import repo_audit as ra  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def repo(**over):
    base = {
        "nameWithOwner": "me/app", "url": "https://github.com/me/app", "isPrivate": False, "isFork": False,
        "isArchived": False, "description": "An app", "pushedAt": "2026-11-20T00:00:00Z",
        "licenseInfo": {"spdxId": "MIT"}, "repositoryTopics": {"totalCount": 2},
        "hasVulnerabilityAlertsEnabled": True,
        "defaultBranchRef": {"name": "main", "branchProtectionRule": {"id": "x"},
                             "target": {"statusCheckRollup": {"state": "SUCCESS"}}},
        "rulesets": {"totalCount": 0},
        "root": {"entries": [{"name": "README.md", "type": "blob"}, {"name": "package.json", "type": "blob"}]},
        "workflows": None,
        "vulnerabilityAlerts": {"totalCount": 0, "nodes": []},
        "pullRequests": {"totalCount": 0, "nodes": []},
        "refs": {"totalCount": 1, "nodes": [{"name": "main", "target": {"committedDate": "2026-11-20T00:00:00Z"}}]},
    }
    base.update(over)
    return base


def wf(name, text):
    return {"entries": [{"name": name, "object": {"text": text, "isBinary": False}}]}


def checks(findings):
    return sorted(f.check for f in findings)


def run(r, actions=None, latest=None):
    return ra.audit([r], NOW, actions_fetcher=lambda _: actions or {"workflows": [], "failing": []},
                    tags_fetcher=lambda used: latest or {})


class CleanRepo(unittest.TestCase):
    def test_healthy_repo_has_no_findings(self):
        self.assertEqual(run(repo()), [])


class Actions(unittest.TestCase):
    def test_disabled_schedule_is_an_error_with_enable_command(self):
        acts = {"workflows": [{"id": 7, "name": "nightly", "path": ".github/workflows/n.yml",
                               "state": "disabled_inactivity"}], "failing": []}
        f = run(repo(), acts)
        self.assertEqual(checks(f), ["workflow_disabled"])
        self.assertEqual(f[0].severity, "error")
        self.assertEqual(f[0].fix, "gh workflow enable 7 -R me/app")

    def test_failing_workflow(self):
        acts = {"workflows": [], "failing": [{"name": "ci", "conclusion": "failure",
                                              "updated_at": "2026-11-28T00:00:00Z", "html_url": "u"}]}
        f = run(repo(), acts)
        self.assertEqual(checks(f), ["workflow_failing"])
        self.assertIn("3 days ago", f[0].message)

    def test_status_rollup_failure_without_actions_runs(self):
        r = repo(defaultBranchRef={"name": "main", "branchProtectionRule": {"id": "x"},
                                   "target": {"statusCheckRollup": {"state": "FAILURE"}}})
        self.assertEqual(checks(run(r)), ["checks_failing"])

    def test_fetch_actions_keeps_only_latest_completed_run_per_active_workflow(self):
        calls = []

        def fake(args, allow_errors=False):
            calls.append(args[0])
            if "/workflows?" in args[0]:
                return {"workflows": [{"id": 1, "state": "active", "path": "a.yml"},
                                      {"id": 2, "state": "active", "path": "b.yml"},
                                      {"id": 3, "state": "disabled_manually", "path": "c.yml"}]}
            return {"workflow_runs": [
                {"workflow_id": 1, "status": "in_progress", "conclusion": None},
                {"workflow_id": 1, "status": "completed", "conclusion": "success"},
                {"workflow_id": 1, "status": "completed", "conclusion": "failure"},
                {"workflow_id": 2, "status": "completed", "conclusion": "startup_failure", "name": "b"},
                {"workflow_id": 3, "status": "completed", "conclusion": "failure"},
            ]}

        orig = ra.gh_json
        ra.gh_json = fake
        try:
            out = ra.fetch_actions(repo(workflows=wf("a.yml", "on: push")))
        finally:
            ra.gh_json = orig
        self.assertEqual([r["workflow_id"] for r in out["failing"]], [2])
        self.assertIn("branch=main", calls[1])

    def test_fetch_actions_skips_repos_without_workflows(self):
        self.assertEqual(ra.fetch_actions(repo()), {"workflows": [], "failing": []})


class Workflows(unittest.TestCase):
    def lint(self, text):
        return [(s, c) for s, c, _, _ in ra.lint_workflow("w.yml", text)]

    def test_script_injection_in_run_block(self):
        text = """permissions: {}
jobs:
  a:
    steps:
      - run: |
          echo "title: ${{ github.event.issue.title }}"
          echo ok
      - run: echo "${{ github.head_ref }}"
      - name: safe
        env:
          T: ${{ github.event.pull_request.title }}
        run: echo "$T ${{ github.event.pull_request.number }}"
"""
        out = ra.lint_workflow("w.yml", text)
        self.assertEqual([(c, w) for _, c, _, w in out], [("script_injection", "w.yml:6"),
                                                         ("script_injection", "w.yml:8")])

    def test_github_script_is_checked_too(self):
        text = """permissions: {}
jobs:
  a:
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
            const b = "${{ github.event.comment.body }}"
"""
        self.assertEqual(self.lint(text), [("error", "script_injection")])

    def test_pull_request_target_checkout_of_head(self):
        text = """on: pull_request_target
permissions: {}
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        self.assertEqual(self.lint(text), [("error", "pr_target_checkout")])
        self.assertEqual(self.lint(text.replace("pull_request_target", "pull_request")), [])

    def test_retired_runner_and_deprecated_command_and_permissions(self):
        text = """jobs:
  a:
    runs-on: ubuntu-20.04
    steps:
      - run: echo "::set-output name=x::1"
  b:
    runs-on: [self-hosted, linux]
  c:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [windows-2019]
"""
        self.assertEqual(self.lint(text), [("error", "retired_runner"), ("warn", "deprecated_command"),
                                           ("info", "no_permissions")])

    def test_write_all_and_branch_refs(self):
        text = """permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/tool@main
      - uses: actions/checkout@v7
      - uses: someone/other@0123456789abcdef0123456789abcdef01234567
"""
        out = ra.lint_workflow("w.yml", text)
        self.assertEqual([(s, c, w) for s, c, _, w in out],
                         [("warn", "write_all_permissions", "w.yml:1"), ("warn", "mutable_action_ref", "w.yml:6")])

    def test_third_party_tag_is_unpinned(self):
        text = """permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: github/codeql-action/init@v4
      - uses: someone/tool@v2
      - uses: someone/other@0123456789abcdef0123456789abcdef01234567 # v2
"""
        out = ra.lint_workflow("w.yml", text)
        self.assertEqual([(s, c, w) for s, c, _, w in out], [("info", "unpinned_action", "w.yml:9")])

    def test_versions_retired_outdated_and_pinned(self):
        refs = [
            ("actions/upload-artifact", "v3", "a.yml:3"),
            ("actions/checkout", "v4", "a.yml:4"),
            ("actions/checkout", "v4", "b.yml:9"),
            ("actions/setup-node", "v6.1.0", "a.yml:5"),
            ("actions/cache", "0123456789abcdef0123456789abcdef01234567", "a.yml:6"),
            ("someone/thing", "main", "a.yml:7"),
            ("x/none", "v1", "a.yml:8"),
        ]
        latest = {"actions/upload-artifact": "v7.0.2", "actions/checkout": "v7.0.1",
                  "actions/setup-node": "v7.2.0", "actions/cache": "v6.1.0", "someone/thing": "v2", "x/none": None}
        out = ra.version_findings("me/app", refs, latest)
        got = [(f.severity, f.check, f.where) for f in out]
        self.assertEqual(got, [("error", "retired_action", "a.yml:3"),
                               ("warn", "outdated_action", "a.yml:4 (+1 more)"),
                               ("info", "outdated_action", "a.yml:5")])

    def test_action_refs_parsing(self):
        text = """steps:
  - uses: actions/checkout@v4
  - uses: 'docker/build-push-action@v6' # comment
  - uses: github/codeql-action/init@v3
  - uses: ./local-action
  - uses: docker://alpine:3
"""
        self.assertEqual([(a, r) for a, r, _ in ra.action_refs("w", text)],
                         [("actions/checkout", "v4"), ("docker/build-push-action", "v6"),
                          ("github/codeql-action", "v3")])

    def test_audit_feeds_workflow_actions_to_the_tag_lookup(self):
        text = "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: Actions/Checkout@v3\n"
        r = repo(workflows=wf("ci.yml", text))
        seen = {}

        def tags(used):
            seen["used"] = used
            return {"actions/checkout": "v5.0.0"}

        f = ra.audit([r], NOW, actions_fetcher=lambda _: {"workflows": [], "failing": []}, tags_fetcher=tags)
        self.assertEqual(seen["used"], {"actions/checkout"})
        self.assertEqual(checks(f), ["outdated_action"])


class RepoBasics(unittest.TestCase):
    def test_public_repo_basics(self):
        r = repo(description="", licenseInfo=None, repositoryTopics={"totalCount": 0},
                 defaultBranchRef={"name": "main", "branchProtectionRule": None, "target": {}},
                 root={"entries": [{"name": "index.html", "type": "blob"}]}, pushedAt="2025-01-01T00:00:00Z")
        self.assertEqual(checks(run(r)), ["inactive", "no_description", "no_license", "no_readme", "no_topics",
                                          "unprotected_branch"])

    def test_private_repo_skips_public_only_checks(self):
        r = repo(isPrivate=True, licenseInfo=None, repositoryTopics={"totalCount": 0},
                 defaultBranchRef={"name": "main", "branchProtectionRule": None, "target": {}})
        self.assertEqual(run(r), [])

    def test_ruleset_counts_as_protection(self):
        r = repo(defaultBranchRef={"name": "main", "branchProtectionRule": None, "target": {}},
                 rulesets={"totalCount": 1})
        self.assertEqual(run(r), [])

    def test_empty_repo(self):
        self.assertEqual(checks(run(repo(defaultBranchRef=None))), ["empty_repo"])

    def test_dependabot_alerts_by_severity(self):
        def alerts(*sevs):
            return {"totalCount": len(sevs), "nodes": [
                {"securityVulnerability": {"severity": s, "package": {"name": f"p{i}"}}} for i, s in enumerate(sevs)]}

        f = run(repo(vulnerabilityAlerts=alerts("HIGH", "LOW", "LOW")))
        self.assertEqual((f[0].severity, f[0].check), ("error", "dependabot_alerts"))
        self.assertIn("1 high, 2 low", f[0].message)
        self.assertEqual(run(repo(vulnerabilityAlerts=alerts("MODERATE")))[0].severity, "warn")

    def test_dependabot_off_only_matters_with_a_manifest(self):
        self.assertEqual(checks(run(repo(hasVulnerabilityAlertsEnabled=False))), ["dependabot_off"])
        readme_only = {"entries": [{"name": "README.md", "type": "blob"}]}
        no_manifest = repo(hasVulnerabilityAlertsEnabled=False, root=readme_only)
        self.assertEqual(run(no_manifest), [])

    def test_stale_prs_split_bots_and_people(self):
        prs = {"totalCount": 3, "nodes": [
            {"number": 1, "title": "Bump x", "createdAt": "2026-08-01T00:00:00Z", "author": {"login": "dependabot"}},
            {"number": 2, "title": "Feature", "createdAt": "2026-09-01T00:00:00Z", "author": {"login": "amy"}},
            {"number": 3, "title": "New", "createdAt": "2026-11-25T00:00:00Z", "author": {"login": "bob"}},
        ]}
        f = run(repo(pullRequests=prs))
        self.assertEqual([(x.check, x.severity) for x in f], [("stale_dependency_prs", "warn"), ("stale_prs", "info")])
        self.assertIn("#1", f[0].message)

    def test_stale_branches(self):
        refs = {"totalCount": 3, "nodes": [
            {"name": "main", "target": {"committedDate": "2020-01-01T00:00:00Z"}},
            {"name": "old", "target": {"committedDate": "2025-01-01T00:00:00Z"}},
            {"name": "new", "target": {"committedDate": "2026-11-01T00:00:00Z"}},
        ]}
        f = run(repo(refs=refs))
        self.assertEqual(checks(f), ["stale_branches"])
        self.assertIn("old", f[0].message)
        self.assertNotIn("new", f[0].message)


class Cli(unittest.TestCase):
    def setUp(self):
        self.orig = (ra.gh_json, ra.fetch_actions, ra.latest_major_tags)

    def tearDown(self):
        ra.gh_json, ra.fetch_actions, ra.latest_major_tags = self.orig

    def fake_gh(self, repos):
        def fake(args, allow_errors=False):
            if args == ["user"]:
                return {"login": "me"}
            return {"data": {"repositoryOwner": {"repositories": {
                "pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": repos}}}}
        ra.gh_json = fake

    def capture(self, argv):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ra.main(argv)
        return code, out.getvalue()

    def test_json_output_filters_forks_and_sets_exit_code(self):
        self.fake_gh([repo(licenseInfo=None), repo(nameWithOwner="me/fork", isFork=True, licenseInfo=None)])
        code, out = self.capture(["--format", "json"])
        data = json.loads(out)
        self.assertEqual({d["repo"] for d in data}, {"me/app"})
        self.assertEqual(code, 0)
        code, _ = self.capture(["--format", "json", "--fail-on", "warn"])
        self.assertEqual(code, 1)

    def test_text_and_markdown_output(self):
        self.fake_gh([repo(description="")])
        code, out = self.capture([])
        self.assertIn("me/app", out)
        self.assertIn("1 repositories audited", out)
        code, out = self.capture(["--format", "md"])
        self.assertIn("| 🔵 | no_description |", out)

    def test_only_and_min_severity(self):
        self.fake_gh([repo(description="", licenseInfo=None)])
        _, out = self.capture(["--format", "csv", "--only", "no_license"])
        self.assertEqual(len(out.strip().splitlines()), 2)
        _, out = self.capture(["--format", "csv", "--min-severity", "warn"])
        self.assertNotIn("no_description", out)

    def test_baseline_hides_known_findings(self):
        import tempfile
        self.fake_gh([repo(description="", licenseInfo=None)])
        _, out = self.capture(["--format", "json", "--only", "no_license,no_description"])
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "base.json"
            path.write_text(out, encoding="utf-8")
            code, out = self.capture(["--format", "json", "--baseline", str(path)])
            self.assertEqual(json.loads(out), [])
            self.assertEqual(code, 0)
            # Only no_license is in the baseline now: no_description is reported as new.
            path.write_text(json.dumps([e for e in json.loads(path.read_text()) if e["check"] == "no_license"]))
            _, out = self.capture(["--format", "json", "--baseline", str(path)])
            self.assertEqual({e["check"] for e in json.loads(out)}, {"no_description"})
            path.write_text("not json")
            code, _ = self.capture(["--format", "json", "--baseline", str(path)])
            self.assertEqual(code, 2)

    def test_sarif_output(self):
        self.fake_gh([repo(description="", licenseInfo=None, workflows={"entries": [{"name": "ci.yml", "object": {
            "isBinary": False,
            "text": "on: push\njobs:\n  a:\n    runs-on: ubuntu-20.04\n    steps:\n      - run: x\n"}}]})])
        graphql = ra.gh_json
        ra.gh_json = lambda args, allow_errors=False: (
            {"workflows": [], "workflow_runs": []} if args[0].startswith("repos/") else graphql(args, allow_errors))
        _, out = self.capture(["--format", "sarif", "--no-version-check", "--only", "no_license,retired_runner"])
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        by_rule = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(by_rule["no_license"]["level"], "warning")
        loc = by_rule["no_license"]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "README.md")
        loc = by_rule["retired_runner"]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], ".github/workflows/ci.yml")
        self.assertEqual(loc["region"]["startLine"], 4)
        for r in run["results"]:
            self.assertEqual(run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"], r["ruleId"])


if __name__ == "__main__":
    unittest.main()
