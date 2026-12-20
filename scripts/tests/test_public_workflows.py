from pathlib import Path
import re
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def load_workflow(path):
    # Keep Actions' "on" key and boolean inputs as written.
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class PublicWorkflowTests(unittest.TestCase):
    def test_public_builds_use_the_event_revision_without_credentials(self):
        for path in WORKFLOWS.iterdir():
            if path.suffix not in {".yaml", ".yml"}:
                continue
            with self.subTest(workflow=path.name):
                workflow = load_workflow(path)
                events = workflow["on"]
                events = {events} if isinstance(events, str) else set(events)
                self.assertNotIn("pull_request_target", events)
                if not events.intersection({"push", "pull_request"}):
                    continue
                if path.name == "docs.yml":
                    self.assertNotIn("pull_request", events)
                    self.assertEqual(workflow["on"]["push"]["branches"], ["master"])
                    continue

                source = path.read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"(?i)\${{[^}]*\bsecrets\b|github\.head_ref\b", source))
                self.assertIsNone(re.search(r"(?i)\bssh-(agent|add)\b|set-url\s+--push\b", source))
                self.assertIn(workflow["permissions"], ({}, {"contents": "read"}))
                for job in workflow["jobs"].values():
                    self.assertIn(job.get("permissions", {}), ({}, {"contents": "read"}))
                    self.assertNotIn("environment", job)
                    for step in job["steps"]:
                        if step.get("uses", "").startswith("actions/checkout@"):
                            self.assertEqual(step["with"]["persist-credentials"], "false")
                            self.assertNotIn("ref", step["with"])
                            self.assertNotIn("repository", step["with"])

    def test_mobile_artifacts_still_run_on_pull_requests_and_master(self):
        workflow = load_workflow(WORKFLOWS / "platform-artifacts.yml")
        self.assertIn("pull_request", workflow["on"])
        self.assertEqual(workflow["on"]["push"]["branches"], ["master"])
        for platform in ("android", "ios"):
            with self.subTest(platform=platform):
                job = workflow["jobs"][platform]
                self.assertNotIn("if", job)
                self.assertTrue(any(
                    step.get("uses", "").startswith("actions/upload-artifact@")
                    for step in job["steps"]
                ))
