import unittest

from engine import DPIEngine
from demo_traffic import reset_engine, run_all
from signatures import DEFAULT_SIGNATURES


class SyntheticDemoScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = DPIEngine()

    def test_every_scenario_signature_id_is_loaded(self):
        loaded = {rule.sig_id for rule in DEFAULT_SIGNATURES}
        output = run_all(self.engine, mode="Prevention", reset=True)
        for result in output["results"]:
            for sig_id in result["expected_sig_ids"]:
                self.assertIn(sig_id, loaded)

    def test_all_synthetic_scenarios_pass_real_engine(self):
        output = run_all(self.engine, mode="Prevention", reset=True)
        failed = [r["id"] for r in output["results"] if r["status"] == "FAIL"]
        self.assertEqual([], failed, "Synthetic demo failures: " + ", ".join(failed))

    def test_reset_clears_demo_traffic(self):
        reset_engine(self.engine)
        self.assertEqual(0, self.engine.total_packets)
        self.assertEqual(0, len(self.engine.recent_packets))
        self.assertEqual(0, len(self.engine.alerts))
        self.assertEqual(0, self.engine.flow_table.active_flow_count())


if __name__ == "__main__":
    unittest.main()
