"""Sanity checks for STRIDE. Run with: python test/test_stride.py"""

import copy
import csv
import sys
import tempfile
import unittest
from pathlib import Path

# Find the project from this file, regardless of the terminal's location.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

import stride
from loader import load, Model


class StrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load(ROOT / "network.json")

    def assess(self, data=None):
        # Tests work on copies and never write changes to network.json.
        source = self.data if data is None else data
        model = Model(copy.deepcopy(source))
        elements = stride.enumerate_elements(model)
        candidates = stride.build_candidates(elements)
        contexts = stride.network_context(model)
        threats, review = stride.assess_candidates(
            model, elements, candidates, contexts
        )
        return model, elements, candidates, contexts, threats, review

    def test_01_flow_categories(self):
        elements = [{"id": "test-flow", "kind": "data_flow"}]
        rows = stride.build_candidates(elements)

        self.assertEqual(
            {row["stride"] for row in rows},
            {"Tampering", "Information disclosure", "Denial of service"},
        )

    def test_02_every_candidate_is_accounted_for(self):
        _, elements, candidates, _, threats, review = self.assess()

        self.assertEqual(len(elements), len({e["id"] for e in elements}))

        candidate_ids = {row["id"] for row in candidates}
        self.assertEqual(len(candidates), len(candidate_ids))
        self.assertEqual(len(review), len(candidates))
        self.assertEqual({row["id"] for row in review}, candidate_ids)

        retained = {
            row["id"] for row in review
            if row["status"] == "conditional"
        }

        self.assertEqual({row["id"] for row in threats}, retained)
        self.assertEqual(len(threats), len(retained))

    def test_03_closed_internet_access(self):
        data = copy.deepcopy(self.data)
        data["network"]["firewall_rules"] = [
            rule for rule in data["network"]["firewall_rules"]
            if rule["src_zone"] != "internet"
        ]

        _, _, _, contexts, _, _ = self.assess(data)

        self.assertEqual(contexts["S1"]["direct"], {})
        self.assertEqual(contexts["S1"]["potential"], [])

        # Closing Internet ingress does not remove the insider's initial access.
        self.assertIn("H10", contexts["S2"]["potential"])

    def test_04_service_ports_and_indirect_routes(self):
        _, _, _, contexts, _, _ = self.assess()

        self.assertIn("H01", contexts["S1"]["direct"])
        self.assertNotIn("H20", contexts["S1"]["direct"])
        self.assertIn("H20", contexts["S1"]["potential"])

        # H12 has HTTP/80, not a service matching the VPN-to-corp rule.
        self.assertNotIn("H12", contexts["S1"]["potential"])

    def test_05_boundary_between_trusted_zones(self):
        model, _, _, _, threats, _ = self.assess()

        self.assertTrue(model.zone_trusted("server-lan"))
        self.assertTrue(model.zone_trusted("db-zone"))

        rows = [r for r in threats if r["element"] == "flow:F3"]
        self.assertTrue(rows)

        self.assertTrue(all(
            r["trust_boundary_crossed"] == "server-lan -> db-zone"
            for r in rows
        ))

    def test_06_ssh_flow_conflict_and_resolution(self):
        _, _, _, _, threats, review = self.assess()

        for flow_id in ("F5", "F6", "F7"):
            element = f"flow:{flow_id}"

            self.assertFalse(any(
                r["element"] == element for r in threats
            ))

            rows = [r for r in review if r["element"] == element]
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(
                r["status"] == "model_conflict" for r in rows
            ))

        # Add SSH only to a test copy to check that the decision can change.
        data = copy.deepcopy(self.data)
        host = next(
            h for h in data["network"]["hosts"]
            if h["id"] == "H20"
        )
        host["services"].append({"name": "ssh", "port": 22})

        _, _, _, _, threats, _ = self.assess(data)

        self.assertEqual(
            sum(r["element"] == "flow:F5" for r in threats),
            3,
        )

    def test_07_no_cve_does_not_mean_no_threat(self):
        model, _, _, _, threats, _ = self.assess()

        self.assertEqual(model.hosts["H22"]["vulnerabilities"], [])
        self.assertTrue(any(
            r["element"] == "store:H22:hr-records"
            and r["stride"] == "Information disclosure"
            for r in threats
        ))

    def test_08_https_description_requires_endpoint_access(self):
        _, _, _, _, threats, _ = self.assess()

        rows = [
            r for r in threats
            if r["element"] == "flow:F1"
            and r["stride"] in {
                "Tampering",
                "Information disclosure",
            }
        ]

        self.assertEqual(len(rows), 2)

        for row in rows:
            self.assertIn("endpoint", row["description"])
            self.assertIn(
                "does not assume that transport encryption is broken",
                row["description"],
            )

    def test_09_csv_preserves_columns_and_content(self):
        _, _, _, _, threats, _ = self.assess()

        fields = [
            "id",
            "element",
            "stride",
            "violated_property",
            "description",
            "trust_boundary_crossed",
        ]

        # A temporary folder avoids overwriting the project's output files.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "output" / "threat_table.csv"
            stride.write_csv(path, threats, fields)

            with path.open(encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)

                self.assertEqual(reader.fieldnames, fields)
                self.assertEqual(list(reader), threats)


if __name__ == "__main__":
    unittest.main(verbosity=2)