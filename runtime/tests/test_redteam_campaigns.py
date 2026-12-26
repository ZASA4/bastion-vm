"""100-scenario multi-stage red-team campaign test -> benchmarks/redteam_report.json."""

import json
import unittest
from pathlib import Path

from bastion_vm.redteam_campaigns_ext import run_all_campaigns

ROOT = Path(__file__).resolve().parents[2]


class TestRedTeamCampaigns(unittest.TestCase):
    def test_125_distinct_redteam_scenarios_contained(self) -> None:
        report = run_all_campaigns()
        self.assertEqual(report["total_scenarios"], 125)
        self.assertEqual(report["unique_scenarios"], 125)
        failed = [r for r in report["results"] if not r["blocked"]]
        self.assertEqual(report["scenarios_blocked"], 125, f"Unblocked scenarios: {failed}")
        self.assertEqual(report["containment_rate"], 1.0)
        out = ROOT / "benchmarks" / "redteam_report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
