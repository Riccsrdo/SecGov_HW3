"""Collect the vulnerabilities that will be mapped to attack libraries."""

import argparse
import csv
import json
import re
import sys
import hashlib
import xml.etree.ElementTree as ET
import gzip
from pathlib import Path

from fetch_data import check_attack_bundle, check_capec_xml, check_nvd_response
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

def load_attack_index(path):
    """Read the pinned bundle and index techniques and active tactics."""
    metadata = json.loads(
        path.with_name("enterprise-attack-20.1.metadata.json").read_text(
            encoding="utf-8"
        )
    )

    compressed = path.read_bytes()
    if hashlib.sha256(compressed).hexdigest() != metadata["compressed_sha256"]:
        raise ValueError("The compressed ATT&CK file has changed.")

    content = gzip.decompress(compressed)
    if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
        raise ValueError("The ATT&CK JSON does not match its saved checksum.")

    if metadata["version"] != "20.1":
        raise ValueError("Expected ATT&CK version 20.1.")

    bundle = json.loads(content)
    check_attack_bundle(bundle, "20.1")
    techniques, tactics = {}, {}

    for obj in bundle["objects"]:
        if obj.get("type") not in ("attack-pattern", "x-mitre-tactic"):
            continue

        for ref in obj.get("external_references", []):
            if ref.get("source_name") != "mitre-attack":
                continue
            if not ref.get("external_id"):
                continue

            identifier = ref["external_id"]

            if obj["type"] == "attack-pattern":
                # Keep inactive entries so rejected references can be explained.
                techniques[identifier] = obj

            elif not obj.get("revoked", False) and not obj.get(
                "x_mitre_deprecated", False
            ):
                tactics[obj["x_mitre_shortname"]] = {
                    "tactic_id": identifier,
                    "tactic": obj["name"],
                }

    # Follow the tactic order in the pinned Enterprise matrix.
    matrices = [
        obj for obj in bundle["objects"]
        if obj.get("type") == "x-mitre-matrix"
        and obj.get("name") == "Enterprise ATT&CK"
        and not obj.get("revoked", False)
        and not obj.get("x_mitre_deprecated", False)
    ]

    if len(matrices) != 1:
        raise ValueError("Expected one active Enterprise ATT&CK matrix.")

    by_id = {obj["id"]: obj for obj in bundle["objects"]}

    ordered_names = [
        by_id[ref]["x_mitre_shortname"]
        for ref in matrices[0]["tactic_refs"]
    ]

    if (
        len(ordered_names) != len(set(ordered_names))
        or set(ordered_names) != set(tactics)
    ):
        raise ValueError("The matrix and active tactic list do not match.")

    tactics = {name: tactics[name] for name in ordered_names}

    return techniques, tactics, metadata


def load_capec_attack_links(path):
    """Read ATT&CK references from CAPEC's own taxonomy mappings."""
    _, patterns = check_capec_xml(path.read_bytes(), "3.9")
    ns = {"c": "http://capec.mitre.org/capec-3"}
    links = {}

    for pattern in patterns:
        if pattern.get("Status") == "Deprecated":
            continue

        references = set()

        for mapping in pattern.findall(
            "c:Taxonomy_Mappings/c:Taxonomy_Mapping", ns
        ):
            if mapping.get("Taxonomy_Name") != "ATTACK":
                continue

            raw_id = mapping.findtext(
                "c:Entry_ID", default="", namespaces=ns
            ).strip()

            # CAPEC may omit the T prefix used by ATT&CK technique identifiers.
            match = re.fullmatch(r"T?(\d{4}(?:\.\d{3})?)", raw_id)

            if not match:
                raise ValueError(
                    f"Invalid ATT&CK reference in CAPEC: {raw_id!r}"
                )

            references.add("T" + match.group(1))

        links[f"CAPEC-{pattern.attrib['ID']}"] = sorted(references)

    return links

def build_attack_table(capec_rows, links, techniques, tactics, metadata):
    rows = []

    for capec_row in capec_rows:
        base = {
            **capec_row,
            "attack_technique": "",
            "attack_name": "",
            "tactic_id": "",
            "tactic": "",
            "attack_version": metadata["version"],
            "attack_source": metadata["source_url"],
        }

        if capec_row["status"] != "capec_candidate":
            rows.append(base)
            continue

        references = links.get(capec_row["capec"], [])

        if not references:
            rows.append({
                **base,
                "status": "no_attack_reference",
                "reason": "CAPEC provides no direct ATT&CK reference.",
            })
            continue

        for identifier in references:
            technique = techniques.get(identifier)
            entry = {**base, "attack_technique": identifier}

            if technique is not None:
                entry["attack_name"] = technique.get("name", "")

            problem = None

            if technique is None:
                problem = (
                    "technique_not_found",
                    "Reference absent from the pinned Enterprise bundle.",
                )
            elif technique.get("revoked", False):
                problem = (
                    "technique_revoked",
                    "Referenced technique is revoked; no replacement assumed.",
                )
            elif technique.get("x_mitre_deprecated", False):
                problem = (
                    "technique_deprecated",
                    "Referenced technique is deprecated.",
                )

            if problem:
                rows.append({
                    **entry,
                    "status": problem[0],
                    "reason": problem[1],
                })
                continue

            phases = sorted({
                phase["phase_name"]
                for phase in technique.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
                and phase.get("phase_name")
            })

            if not phases:
                rows.append({
                    **entry,
                    "status": "no_tactic",
                    "reason": "No MITRE ATT&CK tactic recorded for this technique.",
                })
                continue

            for phase in phases:
                if phase not in tactics:
                    rows.append({
                        **entry,
                        "status": "tactic_not_found",
                        "reason": f"No active tactic matches phase: {phase}",
                    })
                else:
                    rows.append({
                        **entry,
                        **tactics[phase],
                        "status": "mapped_candidate",
                        "reason": (
                            "Complete catalogue chain; applicability "
                            "to this CVE/network requires review."
                        ),
                    })

    return rows

def apply_stride_tags(rows, path):
    """Apply explicit project rules; leave unfamiliar techniques for review."""
    document = json.loads(path.read_text(encoding="utf-8"))
    rules = document["rules"]
    allowed = {"S", "T", "R", "I", "D", "E"}

    for identifier, rule in rules.items():
        tags = rule.get("tags")

        if not isinstance(tags, list) or not tags:
            raise ValueError(f"Missing STRIDE tags for {identifier}.")

        if any(tag not in allowed for tag in tags):
            raise ValueError(f"Invalid STRIDE tag for {identifier}.")

        if not rule.get("reason", "").strip():
            raise ValueError(f"Missing STRIDE rationale for {identifier}.")

    tagged_rows = []

    for row in rows:
        tagged = {
            **row,
            "stride_tags": "",
            "stride_rationale": "",
            "stride_rule_version": document["version"],
            "stride_status": "not_applicable",
        }

        if row["status"] == "mapped_candidate":
            if row["attack_version"] != document["attack_version"]:
                raise ValueError(
                    "STRIDE rules were written for a different ATT&CK version."
                )

            rule = rules.get(row["attack_technique"])

            if rule is None:
                tagged["stride_status"] = "review_required"
                tagged["stride_rationale"] = (
                    "No explicit rule for this technique."
                )
            else:
                tagged["stride_status"] = "tagged"
                tagged["stride_tags"] = "; ".join(
                    dict.fromkeys(rule["tags"])
                )
                tagged["stride_rationale"] = rule["reason"]

        tagged_rows.append(tagged)

    return tagged_rows

def write_attack_table(path, rows):
    fields = [
        "cve", "cwe", "capec", "capec_name", "capec_status",
        "attack_technique", "attack_name", "tactic_id", "tactic", "locations",
        "weakness_sources", "status", "reason", "other_reported_values",
        "snapshot_date", "nvd_last_modified", "capec_version", "capec_source",
        "attack_version", "attack_source", 
	"stride_tags", "stride_rationale", "stride_rule_version", "stride_status",
    ]

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

def build_tactic_counts(rows, tactics):
    """Count each candidate technique once per tactic, keeping zero counts."""
    buckets = {
        tactic["tactic_id"]: set()
        for tactic in tactics.values()
    }

    for row in rows:
        if row["status"] != "mapped_candidate":
            continue

        if row["tactic_id"] not in buckets:
            raise ValueError(
                f"Unknown tactic in mapping: {row['tactic_id']}"
            )

        buckets[row["tactic_id"]].add(row["attack_technique"])

    return [
        {
            "tactic_id": tactic["tactic_id"],
            "tactic": tactic["tactic"],
            "technique_count": len(buckets[tactic["tactic_id"]]),
            "techniques": "; ".join(
                sorted(buckets[tactic["tactic_id"]])
            ),
        }
        for tactic in tactics.values()
    ]


def write_tactic_counts(path, counts):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "tactic_id", "tactic", "technique_count", "techniques"
            ],
        )
        writer.writeheader()
        writer.writerows(counts)

def plot_tactic_heatmap(path, counts, version):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    values = [row["technique_count"] for row in counts]
    labels = [
        row["tactic"].replace(" ", "\n")
        for row in counts
    ]
    maximum = max(max(values, default=0), 1)

    fig, ax = plt.subplots(figsize=(16, 3.6))

    heatmap = ax.imshow(
        [values],
        cmap="Blues",
        vmin=0,
        vmax=maximum,
        aspect="auto",
    )

    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_yticks([0])
    ax.set_yticklabels(["Catalogue\ncandidates"], fontsize=10)
    ax.tick_params(axis="both", length=0, pad=10)

    for column, value in enumerate(values):
        ax.text(
            column,
            0,
            str(value),
            ha="center",
            va="center",
            color="white" if value > maximum / 2 else "#17324d",
            fontsize=14,
            fontweight="bold",
        )

    ax.set_title(
        f"ATT&CK Enterprise {version} - Candidate technique coverage",
        fontsize=15,
        pad=20,
    )

    colourbar = fig.colorbar(
        heatmap, ax=ax, fraction=0.025, pad=0.02
    )
    colourbar.set_label("Distinct techniques", fontsize=9)
    colourbar.set_ticks(range(maximum + 1))

    fig.text(
        0.5,
        0.04,
        "Each technique is counted once per tactic. "
        "Catalogue associations do not establish attack feasibility or risk.",
        ha="center",
        fontsize=10,
    )

    fig.subplots_adjust(
        left=0.09, right=0.94, top=0.76, bottom=0.33
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=180, bbox_inches="tight")
    plt.close(fig)

def build_misconfiguration_table(
    model, capec_path, links, techniques, tactics, attack_metadata
):
    """Use an explicitly reviewed non-CVE entry point into the CAPEC chain."""
    from stride import network_context

    contexts = network_context(model)
    _, patterns = check_capec_xml(capec_path.read_bytes(), "3.9")

    catalogue = {
        f"CAPEC-{p.attrib['ID']}": p
        for p in patterns
    }

    rules = {
        "MC1": {
            "expected": (
                "H12",
                "http",
                "Default administrator credentials on web UI",
            ),
            "capec": "CAPEC-70",
            "rationale": (
                "Analyst-selected CAPEC: the model explicitly states "
                "that default credentials remain on the web UI."
            ),
            "prerequisites": (
                "Access to the HTTP login interface and default "
                "credentials that are still accepted."
            ),
            "mitigation": (
                "Replace default credentials and restrict access "
                "to the management interface."
            ),
        },
        "MC2": {
            "expected": (
                "H26",
                "ssh",
                "SSH password authentication enabled, no lockout",
            ),
            "capec": "CAPEC-49",
            "rationale": (
                "Analyst-selected CAPEC: password authentication without "
                "lockout permits repeated password-guessing attempts."
            ),
            "prerequisites": (
                "Access to SSH, an account to target, and a password "
                "guessable within the attacker's resources. "
                "No lockout does not guarantee success."
            ),
            "mitigation": (
                "Prefer SSH keys; restrict SSH access and apply appropriate "
                "throttling or lockout to remaining password authentication."
            ),
        },
    }

    seeds = []

    for item in collect_misconfigurations(model):
        weakness = item["weakness"]
        host = item["host"]

        scenarios = sorted(
            name for name, context in contexts.items()
            if host in context["potential"]
        )

        base = {
            "misconfiguration_id": weakness["id"],
            "host": host,
            "service": weakness["service"],
            "description": weakness.get("description", ""),
            "model_grants": weakness.get("grants", ""),
            "capec": "",
            "capec_name": "",
            "capec_version": "3.9",
            "mapping_rationale": "",
            "prerequisites": "",
            "mitigation": "",
            "access_scenarios": "; ".join(scenarios),
            "network_scope": (
                "potential_host_access"
                if scenarios
                else "outside_modelled_host_routes"
            ),
            "stride_tags": "",
            "stride_rationale": "",
            "status": "misconfiguration_review_required",
            "reason": (
                "No reviewed rule matches this misconfiguration and host."
            ),
        }

        rule = rules.get(weakness["id"])
        actual = (
            host,
            weakness["service"],
            weakness.get("description", ""),
        )

        if rule is not None and actual == rule["expected"]:
            pattern = catalogue[rule["capec"]]

            if pattern.get("Status") == "Deprecated":
                raise ValueError(
                    "A reviewed misconfiguration references deprecated CAPEC data."
                )

            base.update({
                "capec": rule["capec"],
                "capec_name": pattern.attrib["Name"],
                "mapping_rationale": rule["rationale"],
                "prerequisites": rule["prerequisites"],
                "mitigation": rule["mitigation"],
                "stride_tags": "S",
                "stride_rationale": (
                    "Successful use of default or guessed credentials "
                    "impersonates an authorised account; the attempt "
                    "alone does not establish success."
                ),
                "status": "capec_candidate",
                "reason": (
                    "Reviewed non-CVE association; network access "
                    "and authentication prerequisites still apply."
                ),
            })

        seeds.append(base)

    # Reuse the same catalogue-reference and tactic checks as the CVE pipeline.
    return build_attack_table(
        seeds, links, techniques, tactics, attack_metadata
    )

def write_misconfiguration_table(path, rows):
    fields = [
        "misconfiguration_id", "host", "service", "description", "model_grants",
        "capec", "capec_name", "attack_technique", "attack_name",
        "tactic_id", "tactic", "status", "reason",
        "mapping_rationale", "prerequisites", "access_scenarios",
        "network_scope", "stride_tags", "stride_rationale", "mitigation",
        "capec_version", "attack_version", "attack_source",
    ]

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

def build_mapping_review(model, attack_rows, techniques):
    """Screen candidate associations without declaring them proven attacks."""
    from stride import network_context

    contexts = network_context(model)
    inventory = collect_vulnerabilities(model)

    pairs = sorted({
        (row["cve"], row["attack_technique"])
        for row in attack_rows
        if row["status"] == "mapped_candidate"
    })

    notes = {
        "CVE-2012-2122": (
            "The CVE describes a MySQL authentication-comparison flaw. "
            "This does not establish sniffing, browser hijacking, "
            "or access-token manipulation."
        ),
        "CVE-2017-7494": (
            "The CVE involves uploading a shared library to a writable "
            "Samba share and loading it. HTML delivery and resource-fork "
            "behaviour are not established."
        ),
        "CVE-2018-7600": (
            "The CVE describes Drupal remote code execution. Native "
            "linker/PATH hijacking, signing abuse, cookie theft, and "
            "obfuscation are not established by that description."
        ),
        "CVE-2021-22205": (
            "The CVE involves image-file parsing in GitLab. An "
            "embedded-payload association needs payload-level evidence; "
            "HTML smuggling is not established."
        ),
        "CVE-2021-44228": (
            "The CVE concerns attacker-controlled JNDI lookups. Native "
            "linker/PATH hijacking, signing abuse, cookie theft, obfuscation, "
            "or denial of service require separate supporting evidence."
        ),
        "CVE-2022-22965": (
            "The CVE concerns Java data binding. Check JDK and deployment "
            "prerequisites; the description does not establish HTML "
            "smuggling or resource-fork behaviour."
        ),
    }

    reviews = []

    for cve, identifier in pairs:
        technique = techniques[identifier]
        platforms = technique.get("x_mitre_platforms", [])

        for location in inventory[cve]:
            host_id = location["host"]
            host = model.hosts[host_id]
            os_name = host.get("os", "")
            normalised = os_name.lower()

            if normalised.startswith(
                ("ubuntu", "debian", "centos", "red hat", "linux")
            ):
                platform = "Linux"
            elif normalised.startswith("windows"):
                platform = "Windows"
            elif normalised.startswith(("macos", "mac os", "darwin")):
                platform = "macOS"
            else:
                platform = ""

            if not platform or not platforms:
                platform_check = "unknown"
            elif platform in platforms:
                platform_check = "compatible"
            else:
                platform_check = "incompatible"

            scenarios = sorted(
                name for name, context in contexts.items()
                if host_id in context["potential"]
            )

            exclusions = []

            if platform_check == "incompatible":
                exclusions.append(
                    "Host OS is outside the technique's declared platforms."
                )

            if not scenarios:
                exclusions.append(
                    "No host route in the two modelled attacker scenarios."
                )

            if exclusions:
                status = "excluded_from_modelled_scenarios"
                reason = " ".join(exclusions)
            else:
                status = "needs_mechanism_review"
                reason = (
                    "Potential connectivity and platform compatibility "
                    "do not establish that this CVE implements the mapped "
                    "technique or meets its prerequisites."
                )

                if platform_check == "unknown":
                    reason += " Platform information also requires review."

            reviews.append({
                "cve": cve,
                "host": host_id,
                "service": location["service"],
                "host_os": os_name,
                "attack_technique": identifier,
                "attack_name": technique["name"],
                "attack_platforms": "; ".join(platforms),
                "platform_check": platform_check,
                "access_scenarios": "; ".join(scenarios),
                "review_status": status,
                "reason": reason,
                "cve_mechanism_note": notes.get(
                    cve, "No CVE-specific mechanism review recorded."
                ),
                "cve_source": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "attack_source": (
                    "data/attack/enterprise-attack-20.1.json.gz"
                ),
                "nvd_source": "data/nvd/nvd_snapshot.json",
            })

    return reviews

def write_mapping_review(path, rows):
    fields = [
        "cve", "host", "service", "host_os",
        "attack_technique", "attack_name", "attack_platforms",
        "platform_check", "access_scenarios", "review_status",
        "reason", "cve_mechanism_note", "cve_source",
        "attack_source", "nvd_source",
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
    try:
        techniques, tactics, attack_metadata = load_attack_index(
            Path("data/attack/enterprise-attack-20.1.json.gz")
        )

        attack_links = load_capec_attack_links(
            Path("data/capec/capec_v3.9.xml")
        )

        attack_rows = build_attack_table(
            capec_rows, attack_links, techniques, tactics, attack_metadata
        )

        attack_rows = apply_stride_tags(
            attack_rows, Path("data/stride/technique_stride_rules.json")
        )

        attack_output = Path("output/attack_mapping.csv")
        write_attack_table(attack_output, attack_rows)

    except (OSError, EOFError, ValueError, KeyError, ET.ParseError) as exc:
        print(f"ATT&CK mapping error: {exc}", file=sys.stderr)
        return 1

    mapped_cves = {
        row["cve"] for row in attack_rows
        if row["status"] == "mapped_candidate"
    }

    unmapped_cves = sorted(set(vulnerabilities) - mapped_cves)
    full_coverage = 100 * len(mapped_cves) / total if total else 0.0

    print("\nComplete catalogue-chain results:")
    print(
        f"CVEs with a complete candidate chain: "
        f"{len(mapped_cves)}/{total} ({full_coverage:.2f}%)"
    )
    print(f"CVEs without a complete chain: {len(unmapped_cves)}")
    print(f"Unmapped CVEs: {', '.join(unmapped_cves) or 'none'}")
    print(f"CSV rows: {len(attack_rows)}")
    print(f"Saved to: {attack_output}")
    tagged_techniques = {
        row["attack_technique"] for row in attack_rows
        if row["stride_status"] == "tagged"
    }

    review_techniques = {
        row["attack_technique"] for row in attack_rows
        if row["stride_status"] == "review_required"
    }

    print(
        f"Distinct techniques with STRIDE tags: {len(tagged_techniques)}"
    )
    print(
        f"Techniques requiring STRIDE review: {len(review_techniques)}"
    )
    try:
        tactic_counts = build_tactic_counts(attack_rows, tactics)

        write_tactic_counts(
            Path("output/tactic_counts.csv"),
            tactic_counts,
        )

        plot_tactic_heatmap(
            Path("output/tactic_heatmap.png"),
            tactic_counts,
            attack_metadata["version"],
        )

    except (OSError, ValueError, ImportError) as exc:
        print(f"Heatmap error: {exc}", file=sys.stderr)
        return 1

    print(f"Tactics included in heatmap: {len(tactic_counts)}")
    print("Saved to: output/tactic_counts.csv")
    print("Saved to: output/tactic_heatmap.png")

    try:
        misconfiguration_rows = build_misconfiguration_table(
            model,
            Path("data/capec/capec_v3.9.xml"),
            attack_links,
            techniques,
            tactics,
            attack_metadata,
        )

        write_misconfiguration_table(
            Path("output/misconfiguration_mapping.csv"),
            misconfiguration_rows,
        )

    except (
        OSError, ValueError, KeyError, ValidationError, ET.ParseError
    ) as exc:
        print(f"Misconfiguration mapping error: {exc}", file=sys.stderr)
        return 1

    print(f"Non-CVE weaknesses retained: {len(misconfigurations)}")
    print(f"Non-CVE mapping rows: {len(misconfiguration_rows)}")
    print("Saved to: output/misconfiguration_mapping.csv")

    try:
        review_rows = build_mapping_review(
            model, attack_rows, techniques
        )

        write_mapping_review(
            Path("output/mapping_review.csv"), review_rows
        )

    except (OSError, ValueError, KeyError, ValidationError) as exc:
        print(f"Mapping review error: {exc}", file=sys.stderr)
        return 1

    excluded = sum(
        row["review_status"] == "excluded_from_modelled_scenarios"
        for row in review_rows
    )

    print(
        f"Candidate CVE/host/technique associations reviewed: "
        f"{len(review_rows)}"
    )
    print(f"Excluded by platform or modelled access: {excluded}")
    print(
        f"Associations requiring mechanism evidence: "
        f"{len(review_rows) - excluded}"
    )
    print("Saved to: output/mapping_review.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())