"""Collect the vulnerabilities that will be mapped to attack libraries."""

import argparse
import csv
import json
import re
import sys
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path

from fetch_data import check_capec_xml, check_nvd_response
from loader import Model, ValidationError, load, validate

def collect_vulnerabilities(model):
    """Keep one entry per CVE, together with all its host/service occurrences."""
    inventory = {}

    for host_id, host in sorted(model.hosts.items()):
        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability["cve"]

            # A CVE may affect more than one host. We will look it up once,
            # but keep every occurrence so we know where it matters.
            inventory.setdefault(cve, []).append({
                "host": host_id,
                "service": vulnerability["service"],
            })

    return inventory


def collect_misconfigurations(model):
    """Keep weaknesses without a CVE separate from the CVE inventory."""
    inventory = []

    for host_id, host in sorted(model.hosts.items()):
        for weakness in host.get("misconfigurations", []):
            inventory.append({"host": host_id, "weakness": weakness})

    return inventory

def load_nvd_records(path, expected_cves):
    """Read our saved snapshot without making new network requests."""
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    check_nvd_response(snapshot["response"], expected_cves)

    records = {
        item["cve"]["id"]: item["cve"]
        for item in snapshot["response"]["vulnerabilities"]
    }
    return records, snapshot


def build_cwe_table(inventory, records, snapshot):
    """Keep every distinct reported CWE and explain missing classifications."""
    rows = []

    for cve, locations in sorted(inventory.items()):
        record = records[cve]
        cwe_sources = {}
        other_values = set()

        for weakness in record.get("weaknesses", []):
            source = weakness.get("source", "unknown")
            source_type = weakness.get("type", "unknown")
            evidence = f"{source} ({source_type})"

            for description in weakness.get("description", []):
                value = description.get("value", "").strip()

                # Placeholders such as NVD-CWE-noinfo are not CWE identifiers.
                if re.fullmatch(r"CWE-\d+", value):
                    cwe_sources.setdefault(value, set()).add(evidence)
                elif value:
                    other_values.add(value)

        base = {
            "cve": cve,
            "locations": "; ".join(
                f"{item['host']}:{item['service']}" for item in locations
            ),
            "other_reported_values": "; ".join(sorted(other_values)),
            "snapshot_date": snapshot["retrieved_at_utc"],
            "nvd_last_modified": record.get("lastModified", ""),
        }

        if cwe_sources:
            # Keep multiple CWEs rather than choosing one without justification.
            for cwe, sources in sorted(cwe_sources.items()):
                rows.append({
                    **base,
                    "cwe": cwe,
                    "weakness_sources": "; ".join(sorted(sources)),
                    "status": "cwe_found",
                    "reason": "Specific CWE reported in the NVD snapshot.",
                })
        else:
            reason = "No specific CWE identifier in the saved weakness data."

            if other_values:
                reason += " Reported values: " + "; ".join(sorted(other_values))
            else:
                reason += " No non-empty weakness classification supplied."

            rows.append({
                **base,
                "cwe": "",
                "weakness_sources": "",
                "status": "no_specific_cwe",
                "reason": reason,
            })

    return rows


def write_cwe_table(path, rows):
    fields = [
        "cve", "cwe", "locations", "weakness_sources", "status", "reason",
        "other_reported_values", "snapshot_date", "nvd_last_modified",
    ]

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

def load_capec_index(path):
    """Index the explicit CWE references in non-deprecated CAPEC patterns."""
    content = path.read_bytes()
    metadata = json.loads(
        path.with_suffix(".metadata.json").read_text(encoding="utf-8")
    )

    if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
        raise ValueError("The CAPEC file does not match its saved checksum.")

    if metadata["version"] != "3.9":
        raise ValueError("Expected CAPEC version 3.9.")

    _, patterns = check_capec_xml(content, "3.9")
    namespace = {"c": "http://capec.mitre.org/capec-3"}
    index = {}

    for pattern in patterns:
        if pattern.get("Status") == "Deprecated":
            continue

        entry = {
            "capec": f"CAPEC-{pattern.attrib['ID']}",
            "capec_name": pattern.attrib["Name"],
            "capec_status": pattern.get("Status", ""),
        }

        weaknesses = pattern.findall(
            "c:Related_Weaknesses/c:Related_Weakness", namespace
        )

        # Use the catalogue's direct references, without guessing extra links.
        cwes = {f"CWE-{item.attrib['CWE_ID']}" for item in weaknesses}

        for cwe in sorted(cwes):
            index.setdefault(cwe, []).append(entry)

    return index, metadata


def build_capec_table(cwe_rows, index, metadata):
    rows = []

    for cwe_row in cwe_rows:
        base = {
            **cwe_row,
            "capec": "",
            "capec_name": "",
            "capec_status": "",
            "capec_version": metadata["version"],
            "capec_source": metadata["source_url"],
        }

        if cwe_row["status"] != "cwe_found":
            # Keep the CVE and its explanation when the first link is missing.
            rows.append(base)
            continue

        matches = index.get(cwe_row["cwe"], [])

        if not matches:
            rows.append({
                **base,
                "status": "no_capec_reference",
                "reason": (
                    "No direct reference to this CWE "
                    "in non-deprecated CAPEC patterns."
                ),
            })
            continue

        for match in matches:
            rows.append({
                **base,
                **match,
                "status": "capec_candidate",
                "reason": (
                    "Explicit CAPEC Related_Weakness reference; "
                    "applicability requires review."
                ),
            })

    return rows


def write_capec_table(path, rows):
    fields = [
        "cve", "cwe", "capec", "capec_name", "capec_status", "locations",
        "weakness_sources", "status", "reason", "other_reported_values",
        "snapshot_date", "nvd_last_modified", "capec_version", "capec_source",
    ]

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="Path to network.json")
    args = parser.parse_args()

    try:
        # Reuse the group's loader so all scripts read the same model.
        data = load(args.input)
        validate(data)
        model = Model(data)
    except (ValidationError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    vulnerabilities = collect_vulnerabilities(model)
    misconfigurations = collect_misconfigurations(model)
    occurrences = sum(len(items) for items in vulnerabilities.values())

    print(f"Unique CVEs: {len(vulnerabilities)}")
    print(f"CVE occurrences: {occurrences}")
    print(f"Misconfigurations without CVEs: {len(misconfigurations)}")

    print("\nCVE inventory:")
    for cve, locations in sorted(vulnerabilities.items()):
        location_text = ", ".join(
            f"{item['host']} ({item['service']})" for item in locations
        )
        print(f"  {cve}: {location_text}")

    print("\nMisconfiguration inventory:")
    for item in misconfigurations:
        weakness = item["weakness"]
        print(f"  {weakness['id']}: {item['host']} ({weakness['service']})")

    try:
        records, snapshot = load_nvd_records(
            Path("data/nvd/nvd_snapshot.json"), set(vulnerabilities)
        )

        rows = build_cwe_table(vulnerabilities, records, snapshot)
        output = Path("output/cwe_mapping.csv")
        write_cwe_table(output, rows)

    except (OSError, ValueError, KeyError) as exc:
        print(f"CWE mapping error: {exc}", file=sys.stderr)
        return 1

    # Count distinct CVEs, not CSV rows: one CVE may have several CWEs.
    with_cwe = {
        row["cve"] for row in rows
        if row["status"] == "cwe_found"
    }

    total = len(vulnerabilities)
    coverage = 100 * len(with_cwe) / total if total else 0.0

    print("\nCVE -> CWE results:")
    print(
        f"CVEs with a specific CWE: "
        f"{len(with_cwe)}/{total} ({coverage:.2f}%)"
    )
    print(f"CVEs without a specific CWE: {total - len(with_cwe)}")
    print(f"CSV rows: {len(rows)}")
    print(f"Saved to: {output}")
    print("This is first-hop coverage, not complete ATT&CK mapping coverage.")
    try:
        capec_index, capec_metadata = load_capec_index(
            Path("data/capec/capec_v3.9.xml")
        )

        capec_rows = build_capec_table(rows, capec_index, capec_metadata)
        capec_output = Path("output/cwe_capec_mapping.csv")
        write_capec_table(capec_output, capec_rows)

    except (OSError, ValueError, KeyError, ET.ParseError) as exc:
        print(f"CAPEC mapping error: {exc}", file=sys.stderr)
        return 1

    with_capec = {
        row["cve"] for row in capec_rows
        if row["status"] == "capec_candidate"
    }

    capec_coverage = 100 * len(with_capec) / total if total else 0.0

    print("\nCVE -> CWE -> CAPEC results:")
    print(
        f"CVEs with a CAPEC candidate: "
        f"{len(with_capec)}/{total} ({capec_coverage:.2f}%)"
    )
    print(f"CVEs without a CAPEC candidate: {total - len(with_capec)}")
    print(f"CSV rows: {len(capec_rows)}")
    print(f"Saved to: {capec_output}")
    print("Catalogue links are candidates, not proof of feasible attacks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())