"""Collect the vulnerabilities that will be mapped to attack libraries."""

import argparse
import sys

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

    print("\nInventory only: attack-library mapping has not run yet.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())