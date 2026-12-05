import csv
import math
import time
import argparse
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import networkx as nx
from loader import load, validate, Model, ValidationError, reachability

# CVSS v3.x numeric constants
AV_VAL = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_VAL = {"L": 0.77, "H": 0.44}
UI_VAL = {"N": 0.85, "R": 0.62}
PR_VAL = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
          "C": {"N": 0.85, "L": 0.68, "H": 0.50}}
CIA_VAL = {"N": 0.0, "L": 0.22, "H": 0.56}
# CVSS v2 constants
AV2 = {"N": 1.0, "A": 0.646, "L": 0.395}
AC2 = {"H": 0.35, "M": 0.61, "L": 0.71}
AU2 = {"M": 0.45, "S": 0.56, "N": 0.704}
IMP2 = {"N": 0.0, "P": 0.275, "C": 0.660}
ORD2 = {"N": 0, "P": 1, "C": 2}

PRIVS = ["guest", "user", "root"]
PRIV_ORDER = {"guest": 0, "user": 1, "root": 2}

# Two modelling choiches
LOCAL_PE_GIVES_ROOT = True   # a high-impact LOCAL exploit escalates to root
CRIT_IMPACT_PROXY = True     # trust/misconfig edges get impact from host criticality



# CVSS parsing + version-aware pre/postcondition functions

def parse_vector(vec):
    """'AV:N/AC:L/...' (or 'CVSS:3.1/AV:...') -> dict of metrics."""
    if vec.startswith("CVSS:"):
        vec = vec.split("/", 1)[1]
    return dict(p.split(":") for p in vec.split("/") if ":" in p)


def is_v2(m):
    return "Au" in m          # v2 has Authentication (Au) while v3 has PR/UI/S


def load_cvss(path):
    table = {}
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                table[row["cve"]] = parse_vector(row["vector"])
    except FileNotFoundError:
        print(f"REJECTED: CVSS file not found: {path}", file=sys.stderr)
        sys.exit(1)
    return table


def precondition(m):
    """(reachability_kind, required_source_privilege)."""
    if is_v2(m):
        reach = {"N": "REMOTE", "A": "ADJACENT", "L": "LOCAL"}[m["AV"]]
        req = "guest" if m["Au"] == "N" else "user"
        return reach, req
    reach = {"N": "REMOTE", "A": "ADJACENT", "L": "LOCAL", "P": "PHYSICAL"}[m["AV"]]
    req = {"N": "guest", "L": "user", "H": "root"}[m["PR"]]
    return reach, req


def postcondition(m):
    """Privilege gained on the target."""
    if is_v2(m):
        cmax = max(m["C"], m["I"], m["A"], key=lambda x: ORD2[x])
        return {"N": "guest", "P": "user", "C": "root"}[cmax]
    order = {"N": 0, "L": 1, "H": 2}
    cia_max = max(m["C"], m["I"], m["A"], key=lambda x: order[x])
    if cia_max == "N":
        return "guest"
    if cia_max == "L":
        return "user"
    return "root" if m["S"] == "C" else "user"


def is_high_impact(m):
    return ("C" in (m["C"], m["I"], m["A"])) if is_v2(m) else ("H" in (m["C"], m["I"], m["A"]))


def sojourn(m):
    """Sojourn time lambda = product of the exploitability metrics."""
    if is_v2(m):
        return AV2[m["AV"]] * AC2[m["AC"]] * AU2[m["Au"]]
    return AV_VAL[m["AV"]] * AC_VAL[m["AC"]] * PR_VAL[m["S"]][m["PR"]] * UI_VAL[m["UI"]]


def cia_sum(m):
    """Impact of the target node = C + I + A numeric values."""
    if is_v2(m):
        return IMP2[m["C"]] + IMP2[m["I"]] + IMP2[m["A"]]
    return CIA_VAL[m["C"]] + CIA_VAL[m["I"]] + CIA_VAL[m["A"]]



# Graph construction

def node(priv, host):
    return f"{priv}@{host}"


def crit_impact(model, host):
    if not CRIT_IMPACT_PROXY:
        return 0.0
    crit = model.hosts.get(host, {}).get("criticality", 0)
    return round(crit / 5.0 * (3 * CIA_VAL["H"]), 2)


def build_graph(model, cvss, removed_cves=None, removed_trusts=None,
                removed_misconfigs=None, blocked=None, lambda_factor=1.0):
    removed_cves = removed_cves or set()
    removed_trusts = removed_trusts or set()
    removed_misconfigs = removed_misconfigs or set()
    reach = reachability(model)

    G = nx.DiGraph()
    hosts = list(model.hosts)
    for h in hosts:
        for p in PRIVS:
            G.add_node(node(p, h), host=h, priv=p)
    G.add_node(node("guest", "ATTACKER"), host="ATTACKER", priv="guest")

    for h in hosts:
        G.add_edge(node("root", h), node("user", h), kind="subsume")
        G.add_edge(node("user", h), node("guest", h), kind="subsume")

    def can_reach(src_host, dst_host):
        if blocked and _is_blocked(model, blocked, src_host, dst_host):
            return False
        return bool(reach.get(src_host, {}).get(dst_host))

    # CVE exploit edges
    for h in model.hosts.values():
        hid = h["id"]
        for v in h.get("vulnerabilities", []):
            cve = v["cve"]
            if (hid, cve) in removed_cves:
                continue
            m = cvss.get(cve)
            if not m:
                continue
            reach_kind, req = precondition(m)
            gained = postcondition(m)
            lam = sojourn(m) / lambda_factor
            impact = cia_sum(m)
            if reach_kind in ("REMOTE", "ADJACENT"):
                for src in ["ATTACKER"] + hosts:
                    if src == hid:
                        continue
                    if can_reach(src, hid):
                        G.add_edge(node(req, src), node(gained, hid),
                                   kind="cve", cve=cve, lam=lam, cia=impact)
            else:  # LOCAL / PHYSICAL -> same-host escalation
                if LOCAL_PE_GIVES_ROOT and gained == "user" and is_high_impact(m):
                    gained = "root"
                G.add_edge(node(req, hid), node(gained, hid),
                           kind="cve", cve=cve, lam=lam, cia=impact)

    # Trust-relation edges
    for t in model.trusts:
        if t["id"] in removed_trusts:
            continue
        req = "root" if "root" in (t.get("requires") or "") else \
              ("user" if "user" in (t.get("requires") or "") else "guest")
        grant = t.get("grants", "user")
        G.add_edge(node(req, t["from_host"]), node(grant, t["to_host"]),
                   kind="trust", cve=t["id"], lam=0.5, cia=crit_impact(model, t["to_host"]))

    # Misconfiguration edges
    for h in model.hosts.values():
        for mc in h.get("misconfigurations", []):
            if mc["id"] in removed_misconfigs:
                continue
            grant = mc.get("grants", "user")
            for src in ["ATTACKER"] + hosts:
                if src == h["id"]:
                    continue
                if can_reach(src, h["id"]):
                    G.add_edge(node("guest", src), node(grant, h["id"]),
                               kind="misconfig", cve=mc["id"], lam=0.5,
                               cia=crit_impact(model, h["id"]))
    return G


def _is_blocked(model, blocked, src_host, dst_host):
    if src_host == "ATTACKER":
        return False
    for (bs, bd, _port) in blocked:
        src_match = bs in (src_host, model.zone_of(src_host))
        dst_match = bd in (dst_host, model.zone_of(dst_host), "*")
        if src_match and dst_match:
            return True
    return False

#Path enumration + risk scoring part
def score_path(G, path):
    lambdas, last_impact = [], 0.0
    for a, b in zip(path, path[1:]):
        e = G.edges[a, b]
        if e.get("lam"):
            lambdas.append(e["lam"])
            last_impact = e.get("cia", last_impact)
    if not lambdas:
        return None
    mtao = sum(1.0 / lam for lam in lambdas)
    frac = min(max((mtao - 1.0) / mtao, 1e-9), 0.999999)
    likelihood = -20.0 * math.log10(frac)
    return {"len": len(lambdas), "mtao": mtao,
            "likelihood": likelihood, "impact": last_impact,
            "risk": likelihood * last_impact}


def enumerate_goal(G, start, goal_host, goal_priv, cutoff=10):
    target = node(goal_priv, goal_host)
    if start not in G or target not in G:
        return [], 0.0
    t0 = time.time()
    scored = []
    for p in nx.all_simple_paths(G, start, target, cutoff=cutoff):
        s = score_path(G, p)
        if s:
            s["path"] = p
            scored.append(s)
    scored.sort(key=lambda s: s["risk"], reverse=True)
    return scored, time.time() - t0


def analyse(model, cvss, start=None, cutoff=9, **build_kwargs):
    G = build_graph(model, cvss, **build_kwargs)
    start = start or node("guest", "ATTACKER")
    results = {}
    for g in model.goals:
        paths, secs = enumerate_goal(G, start, g["host"], g["privilege"], cutoff)
        for p in paths:
            p["goal"] = g["id"]
        results[g["id"]] = {"goal": g, "paths": paths, "seconds": secs,
                            "target_risk": max((p["risk"] for p in paths), default=0.0)}
    return G, results