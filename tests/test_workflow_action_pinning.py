#!/usr/bin/env python3
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWorkflowActionPinning(unittest.TestCase):
    def test_release_plugin_actions_pinned(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "release-plugin.yml"
        self.assertTrue(workflow.exists(), f"{workflow} does not exist")
        content = workflow.read_text(encoding="utf-8")

        # Find all `uses: ...` lines
        uses_matches = re.findall(r'uses:\s+([^#\n\s]+)', content)
        for action in uses_matches:
            with self.subTest(action=action):
                self.assertIn('@', action, f"Action missing version tag: {action}")
                _, ref = action.split('@', 1)
                self.assertTrue(
                    re.match(r'^[a-f0-9]{40}$', ref),
                    f"Action {action} in release-plugin.yml must be pinned to a 40-char commit SHA, got: {ref}"
                )

    def test_all_workflows_pinned_to_sha(self):
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        for wf in workflows_dir.glob("*.yml"):
            content = wf.read_text(encoding="utf-8")
            uses_matches = re.findall(r'uses:\s+([^#\n\s]+)', content)
            for action in uses_matches:
                with self.subTest(workflow=wf.name, action=action):
                    self.assertIn('@', action, f"Action {action} in {wf.name} missing '@'")
                    _, ref = action.split('@', 1)
                    self.assertTrue(
                        re.match(r'^[a-f0-9]{40}$', ref),
                        f"Action {action} in {wf.name} must be pinned to a 40-char commit SHA, got: {ref}"
                    )

    def test_auto_release_pr_filters_dev_bumps(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "auto-release-pr.yml"
        self.assertTrue(workflow.exists(), f"{workflow} does not exist")
        content = workflow.read_text(encoding="utf-8")

        # Verify workflow checks for ^bump: and explicitly excludes (-dev|.dev)
        self.assertIn("grep -Eq '(-dev|\\.dev)'", content, "auto-release-pr.yml must filter out -dev and .dev bump commits")
        self.assertNotIn("omawarden/Cargo.toml", content, "plugin release PR must not read engine manifests")

        # Simulate the shell filter regex logic
        def is_release_bump(msg: str) -> bool:
            return bool(re.search(r"^bump:", msg)) and not bool(re.search(r"(-dev|\.dev)", msg))

        self.assertTrue(is_release_bump("bump: omarchy-bitwarden 0.15.1"))
        self.assertFalse(is_release_bump("bump(dev): omarchy-bitwarden 0.15.1-dev"))
        self.assertFalse(is_release_bump("bump: omarchy-bitwarden 0.15.1-dev"))
        self.assertFalse(is_release_bump("bump: omarchy-bitwarden 0.15.1.dev"))
        self.assertFalse(is_release_bump("feat(ui): add something"))

    def test_ci_is_frontend_only(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        content = workflow.read_text(encoding="utf-8")
        self.assertIn("frontend:", content)
        self.assertNotIn("omawarden/**", content, "plugin CI must not watch engine paths")
        self.assertNotIn("backend:", content, "engine tests belong to the engine repository")
        self.assertNotIn("backend-macos:", content)
        self.assertNotIn("cargo ", content)

    def test_auto_tag_only_releases_the_plugin(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "auto-tag.yml"
        content = workflow.read_text(encoding="utf-8")
        self.assertIn("manifest.json", content)
        self.assertIn("omarchy-bitwarden-${PLUGIN_VER}", content)
        self.assertNotIn("omawarden/Cargo.toml", content, "plugin auto-tag must not read engine version")
        self.assertNotIn("omawarden-${CLI_VER}", content)
        self.assertNotIn("release-omawarden.yml", content)

    def test_release_plugin_changelog_is_overlay_scoped(self):
        for name in ("release-plugin.yml", "auto-release-pr.yml"):
            content = (REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertNotIn("--exclude-path", content, "engine paths no longer exist in this repository")
                self.assertIn('tag-pattern "^omarchy-bitwarden-v?[0-9].*"', content)
                self.assertIn('--include-path "components/**"', content)
                self.assertIn('--include-path "OmarchyBitwarden.qml"', content)


if __name__ == "__main__":
    unittest.main()
