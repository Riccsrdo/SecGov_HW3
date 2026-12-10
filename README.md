# Security Governance HW3 — Threat Modeling

This repository contains the group's threat-modeling work for Security Governance HW3. The instructions below cover the STRIDE assessment, attack-library mapping and the attack-graph command provided by Raffaele.

## Run from the repository root

Run all commands from the directory containing `network.json`, `data/`, `script/` and `output/`. The scripts use relative data and output paths.

The STRIDE and mapping examples use the Windows Python launcher and Python 3.14. On other systems, replace `py -3.14` with the appropriate Python command.

### Install dependencies

```powershell
py -3.14 -m pip install -r requirements.txt
```

### Prepare the source data

```powershell
py -3.14 script/fetch_data.py network.json
```
### Validate the model and draw the Level-1 DFD

The PNG also needs the Graphviz system package.

```powershell
py -3.14 script/loader.py network.json --emit-reachability output/reachability_matrix.csv --emit-dfd output/dfd_level1.png
```

### Run the STRIDE assessment

```powershell
py -3.14 script/stride.py network.json
```

### Run the attack-library mapping

```powershell
py -3.14 script/mapper.py network.json
```

Keep `script/console_output.py` alongside these three scripts: they use it to format their terminal output.

The default output provides a compact summary. Add `--verbose` for additional detail, or `--help` to display the available options:

```powershell
py -3.14 script/mapper.py network.json --verbose
```

### Run the attack graph and path-risk analysis

ag.py command:

```powershell
python -I script/ag.py network.json --out output/paths_risk.csv --graph output/attack_graph.png --cutoff 9
```

This command requests path-risk results in `output/paths_risk.csv` and an attack-graph image in `output/attack_graph.png`, using a cutoff of 9.

The command is preserved as supplied. Its execution requires the version of `ag.py` that implements these command-line options and the required dependencies in the Python environment selected by `python`.

### Run the mitigation selection

```powershell
py -3.14 script/mitigate.py network.json
```

This writes `output/mitigation_plan.csv` (before/after for each goal, scenario and budget) and `output/critical_edges.csv`. It scores both attacker scenarios: S1 (external) and S2 (insider on H10).

Useful options:

- `--apply M03 M07` applies only the listed mitigations and prints the risk.
- `--external-only` optimises against S1 only.
- `--no-port-check` uses the same host-pair reachability as `ag.py`.

### Run the tests

```powershell
py -3.14 -m unittest discover -s test -p "test_*.py" -v
```
The tests cover STRIDE and mapping behaviour, input validation, and basic checks on the attack graph and mitigation selection.

## Reproducible source data

`fetch_data.py` reuses and checks the existing snapshots. When the relevant files are absent, it downloads them.

The repository contains:

- An NVD API 2.0 snapshot.
- CAPEC 3.9.
- ATT&CK Enterprise 20.1.

CAPEC and ATT&CK metadata record retrieval details and checksums. NVD API 2.0 is an API version, not a frozen catalogue release; the saved response and retrieval timestamp identify the local snapshot.

Retain the source files and their metadata together. The library mapping can run offline with these files and the Python dependencies installed.

No independent CWE catalogue is downloaded: CWE identifiers come from NVD and are matched to CAPEC relationships.

## Outputs and interpretation

### STRIDE and attack-library mapping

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

For the supplied model and snapshots, STRIDE reviews 330 candidates:

- 281 are retained conditionally.
- 40 are outside modelled access.
- 9 are withheld because of model conflicts.

A retained threat does not establish successful exploitation or a failed control.

The mapping covers 22 unique CVEs. Specific CWE identifiers are available for 19, CAPEC candidates for 15, and complete ATT&CK catalogue chains for 6.

The applicability review contains 30 CVE/host/technique associations: 16 are excluded by platform or modelled access, and 14 still require mechanism evidence. These are catalogue associations, not 14 validated attacks.

The heatmap excludes the separately reported non-CVE weaknesses.

### Attack graph and path-risk analysis

The attack-graph command above specifies these output paths:

| File in `output/` | Purpose |
| --- | --- |
| `paths_risk.csv` | Path-risk results requested by the attack-graph command |
| `attack_graph.png` | Attack-graph visualisation requested by the attack-graph command |

These outputs require separate validation using the integrated version of `ag.py`.

### Mitigation selection

| File in `output/` | Purpose |
| --- | --- |
| `mitigation_plan.csv` | Risk and surviving paths before and after each plan |
| `critical_edges.csv` | Effect of removing each CVE, trust or misconfiguration alone |

## Open integration checks

- Flows F5–F7 describe SSH to H20–H22, but those destinations have no SSH service declared. Confirm the intended model before resolving these warnings.
- Align the DFD representation of data stores with the elements used by STRIDE.
- Ensure the integrated version of `ag.py` includes Raffaele's command-line interface and path enumeration.
- `ag.py` checks reachability per host pair, not per port. `mitigate.py` adds the port check, so its path counts are lower than those of `ag.py`; the baseline target risks are the same.