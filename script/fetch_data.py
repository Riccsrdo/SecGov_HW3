"""Download and preserve the source data used by the mapper."""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from loader import Model, ValidationError, load, validate


def check_nvd_response(payload, expected_cves):
    """Reject incomplete responses instead of silently losing CVEs."""
    if not isinstance(payload, dict):
        raise ValueError("NVD did not return a JSON object.")

    records = payload.get("vulnerabilities")
    if not isinstance(records, list):
        raise ValueError("NVD response has no vulnerabilities list.")

    received = set()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("cve"), dict):
            raise ValueError("Invalid CVE record in the NVD response.")

        cve = record["cve"].get("id")
        if not isinstance(cve, str) or cve in received:
            raise ValueError("Missing or duplicate CVE identifier in the response.")

        received.add(cve)

    missing = expected_cves - received
    unexpected = received - expected_cves

    if missing or unexpected:
        raise ValueError(
            f"NVD inventory mismatch. Missing: {sorted(missing)}; "
            f"unexpected: {sorted(unexpected)}"
        )


def download_nvd(cves, destination):
    # Keep the original snapshot so repeated runs use the same source data.
    if destination.exists():
        snapshot = json.loads(destination.read_text(encoding="utf-8"))
        check_nvd_response(snapshot["response"], cves)
        print(f"Using saved NVD snapshot: {destination}")
        return

    query = urlencode({"cveIds": ",".join(sorted(cves))})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{query}"

    request = Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "SecGov-HW3/1.0",
    })

    print(f"Downloading NVD records for {len(cves)} CVEs...", flush=True)

    with urlopen(request, timeout=60) as response:
        payload = json.load(response)

    # A successful HTTP request is not enough: all requested CVEs must be here.
    check_nvd_response(payload, cves)

    snapshot = {
        "source_url": url,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "api_version": "2.0",
        "response": payload,
    }

    destination.parent.mkdir(parents=True, exist_ok=True)

    # Finish writing a temporary file before giving it the final name.
    temporary = destination.with_suffix(".tmp")
    temporary.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    temporary.replace(destination)

    print(f"Saved {len(cves)} CVE records to {destination}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="Path to network.json")
    args = parser.parse_args()

    try:
        data = load(args.input)
        validate(data)
        cves = Model(data).all_cves()

        if not cves:
            raise ValueError("The model contains no CVEs to download.")

        download_nvd(cves, Path("data/nvd/nvd_snapshot.json"))

    except (ValidationError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())