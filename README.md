# Security Governance HW3 — Threat Modeling

This document describes the STRIDE and attack-library workflow implemented in this branch. It does not certify completion of the attack-graph, path-risk or mitigation tasks.

## Run from the repository root

The commands below use the Windows Python launcher and Python 3.14. On other systems, replace `py -3.14` with the appropriate Python command.

```powershell
py -3.14 -m pip install -r requirements.txt
py -3.14 script/fetch_data.py network.json
py -3.14 script/stride.py network.json
py -3.14 script/mapper.py network.json
py -3.14 -m unittest discover -s test -p "test_*.py" -v
```

Run these commands from the directory containing `network.json`, `data/`, `script/` and `output/`. The scripts use relative data and output paths. Keep `script/console_output.py` alongside the three entry-point scripts.

The default terminal output gives a compact summary. Add `--verbose` to any of the three scripts for additional detail, or `--help` for its options:

```powershell
py -3.14 script/mapper.py network.json --verbose
```

## Reproducible source data

`fetch_data.py` reuses and checks the existing snapshots. When the relevant files are absent, it downloads them. The repository contains an NVD API 2.0 snapshot, CAPEC 3.9 and ATT&CK Enterprise 20.1. CAPEC and ATT&CK metadata record retrieval details and checksums. NVD API 2.0 is an API version, not a frozen catalogue release; the saved response and retrieval timestamp identify the local snapshot.

Retain the source files and their metadata together. The library mapping can run offline with these files and the Python dependencies installed. No independent CWE catalogue is downloaded: CWE identifiers come from NVD and are matched to CAPEC relationships.

## Outputs and interpretation

| File in `output/` | Purpose |
| --- | --- |
| `threat_table.csv` | Conditional STRIDE threats retained for assessment |
| `threat_review.csv` | All candidates, including access exclusions and model conflicts |
| `cwe_mapping.csv` | CVE-to-CWE associations and missing mappings |
| `cwe_capec_mapping.csv` | Candidate CAPEC associations |
| `attack_mapping.csv` | Candidate ATT&CK chains and project-specific STRIDE tags |
| `mapping_review.csv` | Platform, network-access and mechanism review of CVE/host/technique associations |
| `misconfiguration_mapping.csv` | Separate mapping of non-CVE weaknesses |
| `tactic_counts.csv` | Distinct CVE-derived candidate techniques per tactic |
| `tactic_heatmap.png` | Visualisation of those catalogue counts, not a risk score |

For the supplied model and snapshots, STRIDE reviews 330 candidates: 281 are retained conditionally, 40 are outside modelled access, and 9 are withheld because of model conflicts. A retained threat does not establish successful exploitation or a failed control.

The mapping covers 22 unique CVEs. Specific CWE identifiers are available for 19, CAPEC candidates for 15, and complete ATT&CK catalogue chains for 6. The applicability review contains 30 CVE/host/technique associations: 16 are excluded by platform or modelled access, and 14 still require mechanism evidence. These are catalogue associations, not 14 validated attacks. The heatmap excludes the separately reported non-CVE weaknesses.

## Open integration checks

- Flows F5–F7 describe SSH to H20–H22, but those destinations have no SSH service declared. Confirm the intended model before resolving these warnings.
- Align the DFD representation of data stores with the elements used by STRIDE.
- Compare `ag.py` with the group's current main branch before integration. The version in the reviewed ZIP accepts any allowed destination port when constructing remote CVE edges. For example, it creates a MySQL exploit edge from H18 to H20 despite the model permitting only port 22 on that route.

The existing 18 tests cover STRIDE and mapping behaviour; they do not establish correctness of the whole homework pipeline.
