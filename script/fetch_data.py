"""Download and preserve the source data used by the mapper."""

import argparse
import console_output as console
import json
import sys
import hashlib
import xml.etree.ElementTree as ET
import gzip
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


def download_nvd(cves, destination, *, verbose=False):
    # Keep the original snapshot so repeated runs use the same source data.
    if destination.exists():
        snapshot = json.loads(destination.read_text(encoding="utf-8"))
        check_nvd_response(snapshot["response"], cves)
        print(f"[CACHED] NVD API 2.0 | {len(cves)} CVE records")
        if verbose:
            console.note(str(destination), "FILE")
        return

    query = urlencode({"cveIds": ",".join(sorted(cves))})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{query}"

    request = Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "SecGov-HW3/1.0",
    })

    print(f"[FETCH] NVD | requesting {len(cves)} CVE records...", flush=True)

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

    print(f"[READY] NVD API 2.0 | {len(cves)} CVE records")
    if verbose:
        console.note(str(destination), "FILE")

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


def download_capec(destination, *, verbose=False):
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

        print(f"[CACHED] CAPEC {version} | catalogue verified")
        if verbose:
            console.note(f"{destination}; {metadata_path}", "FILES")
        return

    print(f"[FETCH] CAPEC {version}...", flush=True)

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
        f"[READY] CAPEC {version} | {len(patterns)} patterns "
        f"({active_count} non-deprecated)."
    )
    if verbose:
        console.note(f"{destination}; {metadata_path}", "FILES")

def check_attack_bundle(payload, expected_version):
    """Check the Enterprise collection version and the objects we need."""
    if not isinstance(payload, dict) or payload.get("type") != "bundle":
        raise ValueError("The downloaded file is not a STIX bundle.")

    objects = payload.get("objects")

    if not isinstance(objects, list) or not all(isinstance(o, dict) for o in objects):
        raise ValueError("The ATT&CK bundle has an invalid objects list.")

    collections = [
        o for o in objects
        if o.get("type") == "x-mitre-collection"
    ]

    if len(collections) != 1:
        raise ValueError("Expected one ATT&CK collection.")

    collection = collections[0]

    if collection.get("name") != "Enterprise ATT&CK":
        raise ValueError("Expected the Enterprise ATT&CK collection.")

    if collection.get("x_mitre_version") != expected_version:
        raise ValueError("Unexpected ATT&CK release version.")

    active = [
        o for o in objects
        if not o.get("revoked", False)
        and not o.get("x_mitre_deprecated", False)
    ]

    techniques = sum(o.get("type") == "attack-pattern" for o in active)
    tactics = sum(o.get("type") == "x-mitre-tactic" for o in active)

    if not techniques or not tactics:
        raise ValueError("The bundle is missing active techniques or tactics.")

    return techniques, tactics


def download_attack(destination, *, verbose=False):
    version = "20.1"

    url = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        f"master/enterprise-attack/enterprise-attack-{version}.json"
    )

    metadata_path = destination.with_name(
        f"enterprise-attack-{version}.metadata.json"
    )

    if destination.exists() or metadata_path.exists():
        if not (destination.exists() and metadata_path.exists()):
            raise ValueError("Incomplete ATT&CK snapshot: data or metadata missing.")

        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        compressed = destination.read_bytes()

        if hashlib.sha256(compressed).hexdigest() != metadata["compressed_sha256"]:
            raise ValueError("The compressed ATT&CK file has changed.")

        content = gzip.decompress(compressed)

        if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
            raise ValueError("The ATT&CK JSON does not match its saved checksum.")

        if metadata["version"] != version:
            raise ValueError("Unexpected ATT&CK version in metadata.")

        check_attack_bundle(json.loads(content), version)

        print(f"[CACHED] ATT&CK Enterprise {version} | bundle verified")
        if verbose:
            console.note(f"{destination}; {metadata_path}", "FILES")
        return

    print(f"[FETCH] ATT&CK Enterprise {version}...", flush=True)

    request = Request(url, headers={"User-Agent": "SecGov-HW3/1.0"})
    with urlopen(request, timeout=60) as response:
        content = response.read()

    techniques, tactics = check_attack_bundle(json.loads(content), version)

    # Preserve the complete JSON while making it easier to upload to GitHub.
    compressed = gzip.compress(content, compresslevel=6, mtime=0)

    metadata = {
        "source_url": url,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "version": version,
        "format": "STIX 2.1 JSON, gzip-compressed",
        "sha256": hashlib.sha256(content).hexdigest(),
        "compressed_sha256": hashlib.sha256(compressed).hexdigest(),
        "active_techniques_including_subtechniques": techniques,
        "active_tactics": tactics,
    }

    destination.parent.mkdir(parents=True, exist_ok=True)

    data_temp = destination.with_suffix(".tmp")
    metadata_temp = metadata_path.with_suffix(".tmp")

    data_temp.write_bytes(compressed)
    metadata_temp.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    data_temp.replace(destination)
    metadata_temp.replace(metadata_path)

    print(
        f"[READY] ATT&CK {version} | {techniques} active techniques/sub-techniques, "
        f"{tactics} active tactics."
    )
    if verbose:
        console.note(f"Compressed size: {len(compressed) / 1_000_000:.2f} MB")
        console.note(f"{destination}; {metadata_path}", "FILES")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="Path to network.json")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show source file paths and download details")
    args = parser.parse_args()
    console.title("DATA SOURCES | Download or reuse pinned data")
    stage = "Read input model"
    try:
        data = load(args.input)
        validate(data)
        cves = Model(data).all_cves()
        if not cves:
            raise ValueError("The model contains no CVEs to download.")
        stage = "NVD snapshot"
        download_nvd(cves, Path("data/nvd/nvd_snapshot.json"), verbose=args.verbose)
        stage = "CAPEC catalogue"
        download_capec(Path("data/capec/capec_v3.9.xml"), verbose=args.verbose)
        stage = "ATT&CK Enterprise bundle"
        download_attack(Path("data/attack/enterprise-attack-20.1.json.gz"), verbose=args.verbose)
    except (ValidationError, OSError, EOFError, ValueError, KeyError, ET.ParseError) as exc:
        console.error(stage, exc)
        return 1
    console.note("All source files are ready under data/.", "OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())