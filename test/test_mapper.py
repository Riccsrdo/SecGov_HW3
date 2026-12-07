"""Offline checks for the mapper, using the project's pinned source files."""

import copy
import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

import mapper
from loader import Model, load


class MapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = Model(load(ROOT / "network.json"))
        cls.inventory = mapper.collect_vulnerabilities(cls.model)

        records, snapshot = mapper.load_nvd_records(
            ROOT / "data/nvd/nvd_snapshot.json",
            set(cls.inventory),
        )

        cls.cwe_rows = mapper.build_cwe_table(
            cls.inventory, records, snapshot
        )

        cls.capec_path = ROOT / "data/capec/capec_v3.9.xml"
        index, metadata = mapper.load_capec_index(cls.capec_path)

        cls.capec_rows = mapper.build_capec_table(
            cls.cwe_rows, index, metadata
        )

        cls.techniques, cls.tactics, cls.attack_metadata = (
            mapper.load_attack_index(
                ROOT / "data/attack/enterprise-attack-20.1.json.gz"
            )
        )

        cls.links = mapper.load_capec_attack_links(cls.capec_path)

        cls.attack_rows = mapper.build_attack_table(
            cls.capec_rows,
            cls.links,
            cls.techniques,
            cls.tactics,
            cls.attack_metadata,
        )

        cls.rule_path = ROOT / "data/stride/technique_stride_rules.json"

    def test_01_no_cve_disappears_from_the_pipeline(self):
        for rows in (
            self.cwe_rows, self.capec_rows, self.attack_rows
        ):
            self.assertEqual(
                {row["cve"] for row in rows},
                set(self.inventory),
            )
            self.assertTrue(all(row["reason"] for row in rows))

        keys = [
            tuple(row[key] for key in (
                "cve", "cwe", "capec",
                "attack_technique", "tactic_id", "status",
            ))
            for row in self.attack_rows
        ]

        self.assertEqual(len(keys), len(set(keys)))

    def test_02_multiple_cwes_and_missing_classification(self):
        location = [{"host": "H01", "service": "https"}]
        inventory = {"TEST-A": location, "TEST-B": location}

        records = {
            "TEST-A": {
                "weaknesses": [{
                    "description": [
                        {"value": "CWE-22"},
                        {"value": "CWE-78"},
                        {"value": "CWE-22"},
                    ]
                }]
            },
            "TEST-B": {
                "weaknesses": [{
                    "description": [
                        {"value": "NVD-CWE-noinfo"}
                    ]
                }]
            },
        }

        rows = mapper.build_cwe_table(
            inventory, records, {"retrieved_at_utc": "test"}
        )

        self.assertEqual(len(rows), 3)
        self.assertEqual(
            {r["cwe"] for r in rows if r["cve"] == "TEST-A"},
            {"CWE-22", "CWE-78"},
        )

        missing = next(r for r in rows if r["cve"] == "TEST-B")
        self.assertEqual(missing["status"], "no_specific_cwe")
        self.assertEqual(missing["cwe"], "")

    def test_03_inactive_references_and_multiple_tactics(self):
        seed = next(
            r for r in self.capec_rows
            if r["status"] == "capec_candidate"
        )

        # Synthetic objects isolate the cases we want to check.
        techniques = {
            "T9001": {
                "name": "Test technique",
                "kill_chain_phases": [
                    {
                        "kill_chain_name": "mitre-attack",
                        "phase_name": "a",
                    },
                    {
                        "kill_chain_name": "mitre-attack",
                        "phase_name": "b",
                    },
                ],
            },
            "T9002": {"revoked": True},
            "T9003": {"x_mitre_deprecated": True},
            "T9004": {},
        }

        tactics = {
            "a": {"tactic_id": "TA-A", "tactic": "A"},
            "b": {"tactic_id": "TA-B", "tactic": "B"},
        }

        links = {
            seed["capec"]: list(techniques) + ["T9999"]
        }

        rows = mapper.build_attack_table(
            [seed], links, techniques, tactics, self.attack_metadata
        )

        statuses = [row["status"] for row in rows]

        self.assertEqual(statuses.count("mapped_candidate"), 2)
        self.assertEqual(set(statuses), {
            "mapped_candidate",
            "technique_revoked",
            "technique_deprecated",
            "no_tactic",
            "technique_not_found",
        })

    def test_04_unknown_techniques_are_not_given_stride_tags(self):
        rows = [
            {
                "status": "mapped_candidate",
                "attack_version": "20.1",
                "attack_technique": identifier,
            }
            for identifier in ("T1040", "T9999")
        ]

        result = mapper.apply_stride_tags(rows, self.rule_path)

        self.assertEqual(result[0]["stride_tags"], "I")
        self.assertEqual(
            result[1]["stride_status"], "review_required"
        )
        self.assertEqual(result[1]["stride_tags"], "")

    def test_05_heatmap_deduplicates_and_keeps_zero_tactics(self):
        counts = mapper.build_tactic_counts(
            self.attack_rows, self.tactics
        )
        repeated = mapper.build_tactic_counts(
            self.attack_rows * 2, self.tactics
        )

        self.assertEqual(counts, repeated)

        empty = mapper.build_tactic_counts([], self.tactics)

        self.assertEqual(len(empty), len(self.tactics))
        self.assertTrue(
            all(row["technique_count"] == 0 for row in empty)
        )
        self.assertEqual(counts[0]["tactic"], "Reconnaissance")
        self.assertEqual(counts[-1]["tactic"], "Impact")

    def test_06_non_cve_mapping_preserves_scope_and_privileges(self):
        rows = mapper.build_misconfiguration_table(
            self.model,
            self.capec_path,
            self.links,
            self.techniques,
            self.tactics,
            self.attack_metadata,
        )

        self.assertEqual(
            {r["misconfiguration_id"] for r in rows},
            {"MC1", "MC2"},
        )
        self.assertTrue(all(
            r["model_grants"] == "user" and "cve" not in r
            for r in rows
        ))

        for row in rows:
            if row["misconfiguration_id"] == "MC1":
                self.assertEqual(
                    row["attack_technique"], "T1078.001"
                )
                self.assertEqual(
                    row["network_scope"],
                    "outside_modelled_host_routes",
                )
            else:
                self.assertEqual(
                    row["attack_technique"], "T1110.001"
                )
                self.assertEqual(
                    row["access_scenarios"], "S1; S2"
                )

    def test_07_review_rejects_mismatches_without_certifying_others(self):
        rows = mapper.build_mapping_review(
            self.model, self.attack_rows, self.techniques
        )

        mac_only = [
            r for r in rows
            if r["attack_technique"] == "T1564.009"
        ]

        self.assertTrue(mac_only)
        self.assertTrue(all(
            r["platform_check"] == "incompatible"
            for r in mac_only
        ))
        self.assertTrue(all(
            r["review_status"] == "excluded_from_modelled_scenarios"
            for r in mac_only
        ))

        remaining = [
            r for r in rows
            if r["review_status"] != "excluded_from_modelled_scenarios"
        ]

        self.assertTrue(remaining)
        self.assertTrue(all(
            r["review_status"] == "needs_mechanism_review"
            for r in remaining
        ))

        changed = copy.deepcopy(self.model.data)
        host = next(
            h for h in changed["network"]["hosts"]
            if h["id"] == "H19"
        )
        host["os"] = "Unknown OS"

        unknown = mapper.build_mapping_review(
            Model(changed), self.attack_rows, self.techniques
        )

        self.assertTrue(all(
            r["platform_check"] == "unknown"
            for r in unknown if r["host"] == "H19"
        ))

    def test_08_csv_export_preserves_rows_and_rationales(self):
        rows = mapper.apply_stride_tags(
            self.attack_rows, self.rule_path
        )

        # Temporary files keep the real output folder unchanged.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mapping.csv"
            mapper.write_attack_table(path, rows)

            with path.open(
                encoding="utf-8-sig", newline=""
            ) as handle:
                restored = list(csv.DictReader(handle))

        self.assertEqual(restored, rows)

    def test_09_modified_catalogue_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capec_v3.9.xml"

            # Change only a temporary copy, leaving the original intact.
            path.write_bytes(
                self.capec_path.read_bytes() + b"\n"
            )
            path.with_suffix(".metadata.json").write_bytes(
                self.capec_path.with_suffix(
                    ".metadata.json"
                ).read_bytes()
            )

            with self.assertRaisesRegex(ValueError, "checksum"):
                mapper.load_capec_index(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)