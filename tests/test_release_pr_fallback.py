"""The release PR step must not fail the release when the organization blocks
Actions from creating pull requests.

The plugin repository is not the only place this happens: the organization
policy applies to every repository under `omawarden`, so the step degrades to a
warning annotation and leaves the generated body for a human to use.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "auto-release-pr.yml"

GH_STUB = """#!/usr/bin/env bash
case "$1 $2" in
  "pr list")
    exit 0
    ;;
  "pr create")
    echo "$GH_STUB_ERROR" >&2
    exit 1
    ;;
  *)
    exit 0
    ;;
esac
"""


def release_pr_step():
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            if step.get("name") == "Create or update Release PR":
                return step["run"]
    raise AssertionError("Create or update Release PR step not found")


def run_step(error):
    script = re.sub(r"\$\{\{[^}]*\}\}", "bump: test release", release_pr_step())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(GH_STUB, encoding="utf-8")
        gh.chmod(0o755)
        step = root / "step.sh"
        step.write_text(script, encoding="utf-8")
        env = dict(
            os.environ,
            PATH=f"{bin_dir}:{os.environ['PATH']}",
            GH_STUB_ERROR=error,
        )
        return subprocess.run(
            ["bash", str(step)], cwd=tmp, env=env, capture_output=True, text=True
        )


class ReleasePrFallbackTest(unittest.TestCase):
    def test_an_organization_policy_warns_instead_of_failing(self):
        result = run_step(
            "GraphQL: GitHub Actions is not permitted to create or approve pull requests. (createPullRequest)"
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("::warning", result.stdout)
        self.assertIn("develop to main", result.stdout)

    def test_other_errors_still_fail_the_step(self):
        result = run_step("GraphQL: something else went wrong (createPullRequest)")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("something else went wrong", result.stderr)


if __name__ == "__main__":
    unittest.main()
