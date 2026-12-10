"""Sanity checks for LOADER, AG and MITIGATE... python test/test_pipeline.py"""
import copy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from loader import load, validate, Model, ValidationError, reachability
from ag import load_cvss, analyse, precondition, postcondition
from mitigate import Evaluator, greedy, exhaustive, INSIDER


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.data = load(ROOT / "network.json")

    def test_input_is_valid(self):
        self.assertTrue(validate(self.data))
        model = Model(self.data)
        self.assertEqual(len(model.hosts), 27)
        self.assertEqual(len(model.all_cves()), 22)
        self.assertEqual(sum(m["cost"] for m in model.mitigations), 246700)

    def test_unknown_zone_rejected(self):
        with self.assertRaises(ValidationError):
            validate(load(ROOT / "test" / "broken_missing_zone.json"))

    def test_truncated_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"network": {', encoding="utf-8")
            with self.assertRaises(ValidationError):
                load(bad)

    def test_missing_service_rejected(self):
        data = copy.deepcopy(self.data)
        data["network"]["hosts"][0]["vulnerabilities"][0]["service"] = "nope"
        with self.assertRaises(ValidationError):
            validate(data)

    def test_attacker_only_reaches_dmz(self):
        row = reachability(Model(self.data))["ATTACKER"]
        reached = {host for host, ports in row.items() if ports}
        self.assertEqual(reached, {"H01", "H02", "H03", "H04", "H05", "H06"})


class AttackGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = Model(load(ROOT / "network.json"))
        cls.cvss = load_cvss(ROOT / "data" / "cvss" / "cve_cvss.csv")

    def test_pre_and_postconditions(self):
        zerologon = self.cvss["CVE-2020-1472"]
        self.assertEqual(precondition(zerologon), ("REMOTE", "guest"))
        self.assertEqual(postcondition(zerologon), "root")
        dirty_pipe = self.cvss["CVE-2022-0847"]
        self.assertEqual(precondition(dirty_pipe), ("LOCAL", "user"))

    def test_target_risk_matches_report(self):
        _, results = analyse(self.model, self.cvss)
        risks = {g: round(r["target_risk"], 3) for g, r in results.items()}
        self.assertEqual(risks, {"G1": 1.080, "G2": 3.936, "G3": 1.501})


class MitigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = Model(load(ROOT / "network.json"))
        cvss = load_cvss(ROOT / "data" / "cvss" / "cve_cvss.csv")
        cls.ev = Evaluator(cls.model, cvss)

    def test_ids_has_no_effect(self):
        self.assertEqual(self.ev.score(["M18"]), self.ev.score())

    def test_no_mitigation_increases_risk(self):
        base = self.ev.score()
        for mid in self.ev.mitigations:
            self.assertLessEqual(self.ev.score([mid]), base, mid)

    def test_closed_port_gives_no_edge(self):
        # H04 may use 445/3389/22 towards corp-lan, not the printer's port 80
        G = self.ev.graph()
        self.assertFalse(G.has_edge("guest@H04", "user@H12"))

    def test_segmentation_keeps_smb_open(self):
        # M11 blocks 443/8080/8090, so Zerologon (445) must survive
        G = self.ev.graph(["M11"])
        self.assertTrue(G.has_edge("guest@H10", "root@H13"))
        self.assertFalse(G.has_edge("guest@H10", "user@H15"))

    def test_budgets_respected(self):
        for budget in (0.30 * 246700, 0.60 * 246700):
            g = greedy(self.ev, budget)
            e = exhaustive(self.ev, budget)
            self.assertLessEqual(self.ev.cost(g), budget)
            self.assertLessEqual(self.ev.cost(e), budget)
            self.assertLessEqual(self.ev.score(e), self.ev.score(g))

    def test_selection_is_as_good_as_buying_everything(self):
        chosen = exhaustive(self.ev, 0.30 * 246700)
        self.assertEqual(self.ev.score(chosen),
                         self.ev.score(list(self.ev.mitigations)))

    def test_insider_can_be_scored(self):
        risk, paths = self.ev.goals(self.ev.graph(), INSIDER)["G2"]
        self.assertGreater(risk, 0)
        self.assertTrue(paths)


if __name__ == "__main__":
    unittest.main()
