"""Download and preserve the source data used by the mapper."""

import argparse
import json
import sys
import hashlib
import xml.etree.ElementTree as ET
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

def check_capec_xml(content, expected_version):
    """Check that the download is the CAPEC catalogue we requested."""
    root = ET.fromstring(content)
    namespace = "{http://capec.mitre.org/capec-3}"

    if root.tag != namespace + "Attack_Pattern_Catalog":
        raise ValueError("The downloaded file is not a CAPEC catalogue.")

    if root.get("Version") != expected_version:
        raise ValueError("Unexpected CAPEC version in the downloaded file.")

    patterns = root.findall(
        f"{namespace}Attack_Patterns/{namespace}Attack_Pattern"
    )

    if not patterns:
        raise ValueError("The CAPEC catalogue contains no attack patterns.")

    return root, patterns


def download_capec(destination):
    version = "3.9"
    url = f"https://capec.mitre.org/data/xml/capec_v{version}.xml"
    metadata_path = destination.with_suffix(".metadata.json")

    if destination.exists() or metadata_path.exists():
        if not (destination.exists() and metadata_path.exists()):
            raise ValueError("Incomplete CAPEC snapshot: XML or metadata missing.")

        content = destination.read_bytes()
        check_capec_xml(content, version)
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

        # Check that the local XML still matches the recorded download.
        if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
            raise ValueError("The CAPEC file does not match its saved checksum.")

        if metadata["version"] != version:
            raise ValueError("The CAPEC metadata records a different version.")

        print(f"Using saved CAPEC {version} catalogue: {destination}")
        return

    print(f"Downloading CAPEC {version}...", flush=True)

    request = Request(url, headers={"User-Agent": "SecGov-HW3/1.0"})
    with urlopen(request, timeout=60) as response:
        content = response.read()

    root, patterns = check_capec_xml(content, version)
    active_count = sum(p.get("Status") != "Deprecated" for p in patterns)

    metadata = {
        "source_url": url,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "version": root.get("Version"),
        "catalogue_date": root.get("Date"),
        "sha256": hashlib.sha256(content).hexdigest(),
        "total_patterns": len(patterns),
        "non_deprecated_patterns": active_count,
    }

    destination.parent.mkdir(parents=True, exist_ok=True)

    xml_temp = destination.with_suffix(".tmp")
    metadata_temp = metadata_path.with_suffix(".tmp")

    xml_temp.write_bytes(content)
    metadata_temp.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    xml_temp.replace(destination)
    metadata_temp.replace(metadata_path)

    print(
        f"Saved CAPEC {version}: {len(patterns)} patterns "
        f"({active_count} non-deprecated)."
    )
    print(f"XML: {destination}")
    print(f"Metadata: {metadata_path}")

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
        download_capec(Path("data/capec/capec_v3.9.xml"))

    except (ValidationError, OSError, ValueError, KeyError, ET.ParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())