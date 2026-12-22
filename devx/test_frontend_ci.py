import unittest
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "frontend-ci.yml"


class FrontendCiLintTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(WF.read_text(encoding="utf-8"))
        self.job = self.workflow["jobs"]["build-and-lint"]
        self.steps = self.job["steps"]

    def lint_step(self):
        matches = [step for step in self.steps if step.get("name") == "Run linter"]
        self.assertEqual(len(matches), 1, "expected exactly one frontend lint step")
        return matches[0]

    def test_lint_step_is_blocking(self):
        step = self.lint_step()
        command = step.get("run", "").strip()
        self.assertEqual(command, "npm run lint")
        self.assertNotIn("|| true", command)
        self.assertNotIn("|| exit 0", command)
        self.assertNotIn("continue-on-error", step)
        self.assertFalse(self.job.get("continue-on-error", False))

    def test_lint_runs_before_build_and_tests_within_existing_timeout(self):
        names = [step.get("name") for step in self.steps]
        self.assertLess(names.index("Run linter"), names.index("Run production build"))
        self.assertLess(names.index("Run linter"), names.index("Run tests with coverage"))
        self.assertLessEqual(self.job["timeout-minutes"], 15)


if __name__ == "__main__":
    unittest.main()
