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


# Visualisation part

# Colours: top-3 paths use the first three slots of a colour-blind-validated
# categorical palette (they stay distinguishable for all CVD types, all pairs).
TOP_COLORS = ["#257de0", "#f47230", "#00b894"]
INK = "#191919"
INK_2 = "#666666"
BG_EDGE = "#c4c4c4"
GOAL_RING = "#b7950b"
PRIV_BADGE = {"root": "#dc3c3d", "user": "#f18a59", "guest": "#9c9c9c"}
KIND_STYLE = {"cve": "-", "trust": (0, (5, 2.5)), "misconfig": (0, (1.2, 1.8))}

BOX_W, BOX_H = 2.05, 0.78     # host box (data units)
COL_GAP = 3.35                # distance between zone columns
ROW_GAP = 1.38                # distance between hosts in a column


def collapse_path(G, path):
    """
    Node-level path -> host-level view.
      lateral : [(host_a, host_b, exploit_id, kind, priv_gained)]
      escal   : [(host, exploit_id, priv_from, priv_to)]
    Privilege-subsumption edges (root->user->guest on one host) are
    internal bookkeeping and are dropped.
    """
    lateral, escal = [], []
    for a, b in zip(path, path[1:]):
        e = G.edges[a, b]
        if e.get("kind") == "subsume":
            continue
        pa, ha = a.split("@")
        pb, hb = b.split("@")
        if ha == hb:
            escal.append((hb, e.get("cve", ""), pa, pb))
        else:
            lateral.append((ha, hb, e.get("cve", ""), e.get("kind", "cve"), pb))
    return lateral, escal


def route_signature(G, p):
    lat, esc = collapse_path(G, p["path"])
    return tuple((a, b, c) for a, b, c, _k, _p in lat) + tuple((h, c) for h, c, _f, _t in esc)


def pick_top(G, paths, k=3):
    """Top-k paths by risk, skipping paths that are identical at host level."""
    seen, top = set(), []
    for p in sorted(paths, key=lambda s: (-s["risk"], s["len"])):
        sig = route_signature(G, p)
        if sig in seen:
            continue
        seen.add(sig)
        top.append(p)
        if len(top) == k:
            break
    return top


def _zone_layout(model, host_edges, zone_order=None):
    """
    Place zones in columns ordered by attack depth: the mean BFS hop distance
    from the attacker of the zone's hosts that lie on some attack path (zones
    the attacker never reaches go last). 'zone_order'overrides this. Hosts
    inside each column are ordered with barycenter sweeps to reduce crossings.
    """
    H = nx.DiGraph()
    H.add_nodes_from(["ATTACKER", *model.hosts])
    H.add_edges_from(host_edges)
    dist = nx.single_source_shortest_path_length(H, "ATTACKER")

    zone_hosts = {}
    for hid, h in model.hosts.items():
        zone_hosts.setdefault(h["zone"], []).append(hid)

    def zone_key(z):
        ds = [dist[h] for h in zone_hosts[z] if h in dist]
        if not ds:
            return (1, 0.0, z)
        return (0, sum(ds) / len(ds), z)

    zones = sorted(zone_hosts, key=zone_key)
    if zone_order:
        unknown = [z for z in zone_order if z not in zone_hosts]
        if unknown:
            print("WARNING: --zone-order ignores unknown zones:", ", ".join(unknown))
        given = [z for z in zone_order if z in zone_hosts]
        zones = given + [z for z in zones if z not in given]
    cols = [["ATTACKER"]] + [sorted(zone_hosts[z]) for z in zones]

    # barycenter ordering (undirected neighbourhood, both sweep directions)
    U = H.to_undirected()
    pos_idx = {h: i for col in cols for i, h in enumerate(col)}
    for _sweep in range(6):
        order = range(1, len(cols)) if _sweep % 2 == 0 else range(len(cols) - 2, 0, -1)
        for ci in order:
            col = cols[ci]

            def bary(h):
                nb = [n for n in U.neighbors(h) if n not in col]
                if not nb:
                    return pos_idx[h]
                return sum(pos_idx[n] - (len(_col_of(cols, n)) - 1) / 2 for n in nb) / len(nb) \
                    + (len(col) - 1) / 2
            col.sort(key=lambda h: (bary(h), h))
            for i, h in enumerate(col):
                pos_idx[h] = i

    # each column is centred vertically around y = 0
    pos = {}
    for ci, col in enumerate(cols):
        for i, h in enumerate(col):
            pos[h] = (ci * COL_GAP, ((len(col) - 1) / 2 - i) * ROW_GAP)
    return zones, cols, pos, dist


def _col_of(cols, h):
    for c in cols:
        if h in c:
            return c
    return [h]


def _arc_rad(pa, pb):
    """Curvature for an edge between two hosts of the same column."""
    return 0.55 if pb[1] < pa[1] else -0.55


def _bezier_pt(pa, pb, rad, t=0.5):
    """Point at parameter t on matplotlib's arc3 quadratic Bezier (equal aspect)."""
    (x1, y1), (x2, y2) = pa, pb
    dx, dy = x2 - x1, y2 - y1
    cx, cy = (x1 + x2) / 2 + rad * dy, (y1 + y2) / 2 - rad * dx
    u = 1 - t
    return (u * u * x1 + 2 * u * t * cx + t * t * x2,
            u * u * y1 + 2 * u * t * cy + t * t * y2)


def _assign_ports(edges, pos):
    """
    Spread the edges that leave/enter the same side of a host box over
    distinct 'ports' along that side, ordered by the y of the other end, so
    bundles fan out instead of piling onto the box centre.
    Returns {(ha, hb): (y_out, y_in)} for inter-column edges.
    """
    sides = {}                                    # (host, side) -> [(other_y, key, role)]
    for (ha, hb) in edges:
        dx = pos[hb][0] - pos[ha][0]
        if abs(dx) < 1e-6:
            continue
        out_side, in_side = ("R", "L") if dx > 0 else ("L", "R")
        sides.setdefault((ha, out_side), []).append((pos[hb][1], (ha, hb), 0))
        sides.setdefault((hb, in_side), []).append((pos[ha][1], (ha, hb), 1))
    ports = {}
    span = BOX_H * 0.62
    for (h, _side), lst in sides.items():
        lst.sort(key=lambda t: -t[0])             # top neighbour -> top port
        n = len(lst)
        for i, (_oy, key, role) in enumerate(lst):
            off = 0.0 if n == 1 else span / 2 - i * span / (n - 1)
            ports.setdefault(key, [0.0, 0.0])[role] = pos[h][1] + off
    return {k: tuple(v) for k, v in ports.items()}


def _layered_path(pa, pb, y_out, y_in, cols, pos, dy=0.0):
    """
    Route an inter-column edge as smooth S-curves with horizontal tangents:
    leave the source box from the side facing the target, pass every
    intermediate column through the free gap between its boxes that is
    closest to the straight line, and enter the target box from the side.
    Returns (vertices, codes, samples) for a matplotlib Path.
    """
    from matplotlib.path import Path
    ca, cb = round(pa[0] / COL_GAP), round(pb[0] / COL_GAP)
    sgn = 1 if cb > ca else -1
    start = (pa[0] + sgn * BOX_W / 2, y_out + dy)
    end = (pb[0] - sgn * BOX_W / 2, y_in + dy)
    way = [start]
    for c in range(ca + sgn, cb, sgn):
        xc = c * COL_GAP
        f = (xc - start[0]) / (end[0] - start[0])
        y_lin = start[1] + f * (end[1] - start[1])
        ys = sorted(pos[h][1] for h in cols[c])
        gaps = [(ys[i] + ys[i + 1]) / 2 for i in range(len(ys) - 1)]
        gaps += [ys[0] - ROW_GAP / 2, ys[-1] + ROW_GAP / 2]
        gy = min(gaps, key=lambda g: abs(g - y_lin)) + dy
        way += [(xc - sgn * (BOX_W / 2 + 0.12), gy), (xc + sgn * (BOX_W / 2 + 0.12), gy)]
    way.append(end)

    verts, codes, samples = [way[0]], [Path.MOVETO], [way[0]]
    for i, (p0, p3) in enumerate(zip(way, way[1:])):
        through_column = i % 2 == 1               # odd segments cross a column gap
        if through_column:
            verts.append(p3); codes.append(Path.LINETO)
            samples += [(p0[0] + (p3[0] - p0[0]) * t / 6, p0[1]) for t in range(1, 7)]
            continue
        hx = (p3[0] - p0[0]) / 2
        p1, p2 = (p0[0] + hx, p0[1]), (p3[0] - hx, p3[1])
        verts += [p1, p2, p3]; codes += [Path.CURVE4] * 3
        for k in range(1, 13):
            t = k / 12; u = 1 - t
            samples.append((u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0],
                            u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1]))
    return verts, codes, samples


def _place_label(samples, text, boxes, taken):
    """Choose a point along the edge where the label overlaps no host box and
    no label already placed; returns (x, y) and records the label's extent."""
    lw = len(text) * 0.066 + 0.16
    lh = 0.24

    def overlaps(x, y):
        for c in boxes:
            if abs(x - c[0]) <= (lw + BOX_W) / 2 + 0.02 and abs(y - c[1]) <= (lh + BOX_H) / 2 + 0.02:
                return True
        for (tx_, ty_, tw, th) in taken:
            if abs(x - tx_) <= (lw + tw) / 2 + 0.03 and abs(y - ty_) <= (lh + th) / 2 + 0.02:
                return True
        return False

    n = len(samples) - 1
    for f in (0.5, 0.42, 0.58, 0.34, 0.66, 0.27, 0.73, 0.2, 0.8, 0.14, 0.86):
        x, y = samples[round(f * n)]
        if not overlaps(x, y):
            taken.append((x, y, lw, lh))
            return x, y
    x, y = samples[n // 2]
    taken.append((x, y, lw, lh))
    return x, y


def _fmt_route(G, p):
    lat, esc = collapse_path(G, p["path"])
    esc_by_host = {}
    for h, c, _f, t in esc:
        esc_by_host.setdefault(h, []).append(f"{c}→{t}")
    parts = ["Internet"]
    for (_a, b, c, _k, pb) in lat:
        s = f"─{c}→ {b}[{pb}]"
        if b in esc_by_host:
            s += " ⇑" + ",".join(esc_by_host.pop(b))
        parts.append(s)
    return " ".join(parts)


def draw(model, G, results, out_path, focus_goal=None, cutoff=None, zone_order=None):
    """Render the host-level attack graph with the top-3 paths highlighted."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    from matplotlib.path import Path as MPath

    goals_in_view = [focus_goal] if focus_goal else list(results)
    all_paths = [p for gid in goals_in_view for p in results[gid]["paths"]]
    top = pick_top(G, all_paths, 3)

    # ---- host-level background edges: every step used by some attack path ----
    bg = {}      # (ha, hb) -> {"kinds": set, "ids": set}
    for p in all_paths:
        lat, _ = collapse_path(G, p["path"])
        for (ha, hb, c, k, _pb) in lat:
            d = bg.setdefault((ha, hb), {"kinds": set(), "ids": set()})
            d["kinds"].add(k)
            d["ids"].add(c)

    # the layout always uses every goal's paths, so per-goal figures share
    # the same column order and host positions as the overall figure
    layout_edges = {(ha, hb) for r in results.values() for p in r["paths"]
                    for (ha, hb, *_rest) in collapse_path(G, p["path"])[0]}
    zones, cols, pos, _dist = _zone_layout(model, list(layout_edges), zone_order)
    on_path = {h for e in bg for h in e}

    # ---- top-path overlays ----
    top_steps = {}        # (ha, hb, id, kind) -> [rank, ...]
    escal_by_host = {}    # host -> {(id, to): [ranks]}
    priv_by_host = {}     # host -> best privilege reached on a top path
    for r, p in enumerate(top):
        lat, esc = collapse_path(G, p["path"])
        for (ha, hb, c, k, pb) in lat:
            top_steps.setdefault((ha, hb, c, k), []).append(r)
            if PRIV_ORDER[pb] >= PRIV_ORDER.get(priv_by_host.get(hb, "guest"), 0):
                priv_by_host[hb] = pb
        for (hh, c, _pf, pt) in esc:
            escal_by_host.setdefault(hh, {}).setdefault((c, pt), []).append(r)
            if PRIV_ORDER[pt] >= PRIV_ORDER.get(priv_by_host.get(hh, "guest"), 0):
                priv_by_host[hh] = pt

    # ---- figure ----
    n_cols = len(cols)
    maxlen = max(len(c) for c in cols)
    width = max(18, n_cols * 3.0 + 1)
    graph_h = max(8.5, maxlen * 1.25 + 2.2)
    n_rows = len(top) + len(goals_in_view) + 2.6     # header + gap + sub-header
    row_in = 0.27                                     # inches per table row
    table_h = n_rows * row_in + 0.2
    fig = plt.figure(figsize=(width, graph_h + table_h), dpi=150)
    gs = fig.add_gridspec(2, 1, height_ratios=[graph_h, table_h], hspace=0.02)
    ax = fig.add_subplot(gs[0])
    tx = fig.add_subplot(gs[1])
    ax.set_aspect("equal")
    ax.axis("off")
    tx.axis("off")

    y_top = (maxlen - 1) / 2 * ROW_GAP + BOX_H / 2 + 0.95
    y_bot = -(maxlen - 1) / 2 * ROW_GAP - BOX_H / 2 - 0.55
    ax.set_xlim(-COL_GAP / 2 - 0.1, (n_cols - 1) * COL_GAP + COL_GAP / 2 + 0.1)
    ax.set_ylim(y_bot - 0.1, y_top + 0.15)

    # ---- trust-boundary bands (one per zone column) ----
    band_w = COL_GAP - 0.45
    col_zone = ["internet"] + zones
    for ci, z in enumerate(col_zone):
        x0 = ci * COL_GAP - band_w / 2
        trusted = z != "internet" and model.zone_trusted(z)
        ax.add_patch(Rectangle((x0, y_bot), band_w, y_top - y_bot,
                               facecolor="#f4f6f8" if trusted else "#fdf0ef",
                               edgecolor="#9aa5b1" if trusted else "#d9534f",
                               linestyle="-" if trusted else (0, (5, 3)),
                               linewidth=1.1, zorder=0))
        ax.text(ci * COL_GAP, y_top - 0.22, z, ha="center", va="top",
                fontsize=11, fontweight="bold", color=INK, zorder=1)
        ax.text(ci * COL_GAP, y_top - 0.55, "trusted" if trusted else "UNTRUSTED",
                ha="center", va="top", fontsize=8,
                color=INK_2 if trusted else "#b03a2e", zorder=1)

    # ---- host boxes ----
    goals = {}
    for g in model.goals:
        goals.setdefault(g["host"], []).append(g)
    patches = {}
    taken = []          # extents of labels already placed
    for h, (x, y) in pos.items():
        faded = h != "ATTACKER" and h not in on_path
        if h == "ATTACKER":
            fc, ec, lw = INK, INK, 1.5
        elif h in goals and (not focus_goal or any(g["id"] == focus_goal for g in goals[h])):
            fc, ec, lw = "#fff8e1", GOAL_RING, 2.6
        else:
            fc, ec, lw = ("#ffffff", "#c9ced4", 0.8) if faded else ("#ffffff", "#5d6d7e", 1.1)
        patch = FancyBboxPatch((x - BOX_W / 2, y - BOX_H / 2), BOX_W, BOX_H,
                               boxstyle="round,pad=0.02,rounding_size=0.12",
                               facecolor=fc, edgecolor=ec, linewidth=lw, zorder=5)
        ax.add_patch(patch)
        patches[h] = patch
        if h == "ATTACKER":
            ax.text(x, y + 0.1, "Internet", ha="center", va="center", color="white",
                    fontsize=10.5, fontweight="bold", zorder=6)
            ax.text(x, y - 0.17, "attacker (S1)", ha="center", va="center",
                    color="#dddddd", fontsize=8, zorder=6)
            continue
        hd = model.hosts[h]
        tc = "#a0a7ae" if faded else INK
        ax.text(x, y + 0.13, f"{h}  {hd['name']}", ha="center", va="center",
                fontsize=9, fontweight="bold", color=tc, zorder=6)
        n_v = len(hd.get("vulnerabilities", [])) + len(hd.get("misconfigurations", []))
        sub = f"crit {hd.get('criticality', '?')} · " + \
              (f"{n_v} weakness{'es' if n_v != 1 else ''}" if n_v else "no known vulns")
        ax.text(x, y - 0.15, sub, ha="center", va="center", fontsize=7.3,
                color="#b5bbc1" if faded else INK_2, zorder=6)
        # goal tag
        if h in goals:
            gtxt = " / ".join(f"{g['id']} {g['privilege']}" for g in goals[h])
            ax.text(x - BOX_W / 2 + 0.02, y + BOX_H / 2 + 0.03, f"GOAL {gtxt}",
                    ha="left", va="bottom", fontsize=7.5, fontweight="bold",
                    color="white", zorder=7,
                    bbox=dict(boxstyle="round,pad=0.18", fc=GOAL_RING, ec="none"))
        # privilege badge reached on a top path
        if h in priv_by_host:
            pv = priv_by_host[h]
            ax.text(x + BOX_W / 2 - 0.02, y + BOX_H / 2 + 0.03, pv.upper(),
                    ha="right", va="bottom", fontsize=7, fontweight="bold",
                    color="white", zorder=7,
                    bbox=dict(boxstyle="round,pad=0.18", fc=PRIV_BADGE[pv], ec="none"))
        # local privilege escalations used by top paths
        if h in escal_by_host:
            items = []
            for (c, pt), ranks in escal_by_host[h].items():
                tag = ",".join(f"#{r + 1}" for r in sorted(set(ranks)))
                items.append(f"{tag} ⇑ {c} → {pt}")
            n_l, w_l = len(items), max(len(t) for t in items) * 0.062 + 0.1
            taken.append((x, y - BOX_H / 2 - 0.06 - n_l * 0.1, w_l, n_l * 0.2 + 0.05))
            ax.text(x, y - BOX_H / 2 - 0.06, "\n".join(items), ha="center", va="top",
                    fontsize=6.8, color=INK, zorder=7,
                    bbox=dict(boxstyle="round,pad=0.15", fc="#ffffff", ec="#5d6d7e", lw=0.6))

    # ---- edge routing ----
    centres = list(pos.values())
    all_keys = set(bg) | {(a_, b_) for (a_, b_, _c, _k) in top_steps}
    ports = _assign_ports(all_keys, pos)

    def edge_geometry(ha, hb, dy=0.0):
        """('path', verts, codes, samples) for inter-column edges,
        ('arc', rad, samples) for same-column edges."""
        pa, pb = pos[ha], pos[hb]
        if (ha, hb) in ports:
            yo, yi = ports[(ha, hb)]
            v, c, smp = _layered_path(pa, pb, yo, yi, cols, pos, dy)
            return ("path", v, c, smp)
        rad = _arc_rad(pa, pb)
        smp = [_bezier_pt(pa, pb, rad, t / 20) for t in range(21)]
        return ("arc", rad, smp)

    def add_edge(ha, hb, dy, **style):
        geo = edge_geometry(ha, hb, dy)
        if geo[0] == "path":
            ap = FancyArrowPatch(path=MPath(geo[1], geo[2]), **style)
        else:
            ap = FancyArrowPatch(pos[ha], pos[hb], patchA=patches[ha], patchB=patches[hb],
                                 connectionstyle=f"arc3,rad={geo[1]}", shrinkA=1, shrinkB=1,
                                 **style)
        ax.add_patch(ap)
        return geo[-1]

    # ---- background edges ----
    for (ha, hb), d in bg.items():
        ls = KIND_STYLE["cve"] if "cve" in d["kinds"] else KIND_STYLE[sorted(d["kinds"])[0]]
        add_edge(ha, hb, 0.0, arrowstyle="-|>,head_length=4,head_width=2.2",
                 color=BG_EDGE, linewidth=0.8, linestyle=ls, zorder=2)

    # ---- top-3 overlays (parallel lanes where steps are shared) ----
    lane = 0.1
    for (ha, hb, c, k), ranks in top_steps.items():
        ranks = sorted(set(ranks))
        mid_samples = None
        for i, r in enumerate(ranks):
            off = ((len(ranks) - 1) / 2 - i) * lane
            smp = add_edge(ha, hb, off if (ha, hb) in ports else 0.0,
                           arrowstyle="-|>,head_length=7,head_width=3.6",
                           color=TOP_COLORS[r], linewidth=2.6,
                           linestyle=KIND_STYLE.get(k, "-"),
                           zorder=4 + (3 - r) * 0.1)
            if i == (len(ranks) - 1) // 2:
                mid_samples = smp
        text = ",".join(f"#{r + 1}" for r in ranks) + f"  {c}"
        mx, my = _place_label(mid_samples, text, centres, taken)
        ax.text(mx, my, text, ha="center", va="center", fontsize=7.2,
                color=INK, zorder=8,
                bbox=dict(boxstyle="round,pad=0.2", fc="white",
                          ec=TOP_COLORS[ranks[0]], lw=1.2))

    # ---- title + legend ----
    n_paths = len(all_paths)
    scope = f"goal {focus_goal}" if focus_goal else f"{len(goals_in_view)} goals"
    ax.set_title(f"Attack graph — {n_paths} attack paths to {scope}"
                 + (f" (cutoff {cutoff} steps)" if cutoff else "")
                 + "; top-3 by risk highlighted",
                 fontsize=15, fontweight="bold", color=INK, loc="left", pad=14)
    legend = [Line2D([], [], color=TOP_COLORS[r], lw=2.6,
                     label=f"#{r + 1} path  {top[r]['goal']}  risk {top[r]['risk']:.2f}")
              for r in range(len(top))]
    legend += [
        Line2D([], [], color=BG_EDGE, lw=1.0, label="other attack step (on some path)"),
        Line2D([], [], color=INK_2, lw=1.4, linestyle=KIND_STYLE["cve"], label="CVE exploit"),
        Line2D([], [], color=INK_2, lw=1.4, linestyle=KIND_STYLE["trust"], label="trust relation (T*)"),
        Line2D([], [], color=INK_2, lw=1.4, linestyle=KIND_STYLE["misconfig"], label="misconfiguration (MC*)"),
        Patch(facecolor="#fdf0ef", edgecolor="#d9534f", linestyle="--", label="untrusted zone"),
        Patch(facecolor="#f4f6f8", edgecolor="#9aa5b1", label="trusted zone"),
        Patch(facecolor="#fff8e1", edgecolor=GOAL_RING, linewidth=2, label="attacker goal"),
        Patch(facecolor="white", edgecolor="#c9ced4", label="host on no attack path"),
    ]
    ax.legend(handles=legend, loc="upper left", bbox_to_anchor=(1.0, 1.0),
              fontsize=8.5, frameon=False, borderaxespad=0.3)

    # ---- table: top-3 paths + per-goal summary ----
    y = 0.97
    step = row_in / table_h
    hdr = dict(fontsize=8.5, fontweight="bold", color=INK_2, va="top",
               transform=tx.transAxes)
    colx = [0.0, 0.028, 0.055, 0.085, 0.12, 0.165, 0.2, 0.24]
    for x_, t_ in zip(colx, ["rank", "goal", "steps", "MTAO", "likelihood",
                             "impact", "risk", "route (exploit → host[privilege];"
                             " ⇑ = local privilege escalation)"]):
        tx.text(x_, y, t_, **hdr)
    y -= step
    for r, p in enumerate(top):
        tx.add_patch(Rectangle((0.0, y - step * 0.75), 0.006, step * 0.6,
                               transform=tx.transAxes, color=TOP_COLORS[r], clip_on=False))
        vals = [f"#{r + 1}", p["goal"], str(p["len"]), f"{p['mtao']:.2f}",
                f"{p['likelihood']:.3f}", f"{p['impact']:.2f}", f"{p['risk']:.3f}"]
        for i, (x_, v) in enumerate(zip(colx[1:], vals[1:]), 1):
            tx.text(x_, y, v, fontsize=8.5, color=INK, va="top", transform=tx.transAxes,
                    family="monospace" if i >= 2 else None)
        tx.text(0.009, y, vals[0], fontsize=8.5, color=INK, va="top",
                fontweight="bold", transform=tx.transAxes)
        tx.text(colx[-1], y, _fmt_route(G, p), fontsize=8, color=INK, va="top",
                transform=tx.transAxes, family="monospace")
        y -= step
    y -= step * 0.35
    tx.text(0.0, y, "Per-goal summary", **hdr)
    y -= step
    for gid in goals_in_view:
        r = results[gid]
        g = r["goal"]
        if r["paths"]:
            line = (f"{gid}  {g['description']} ({g['privilege']}@{g['host']}): "
                    f"{len(r['paths'])} paths, target risk {r['target_risk']:.3f}, "
                    f"enumerated in {r['seconds'] * 1000:.1f} ms")
        else:
            line = f"{gid}  {g['description']} ({g['privilege']}@{g['host']}): NO PATH"
        tx.text(0.0, y, line, fontsize=8.5, color=INK, va="top", transform=tx.transAxes)
        y -= step

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("Attack-graph figure ->", out_path)

#Cli stuff
def main():
    ap = argparse.ArgumentParser(description="AG — attack graph & risk")
    ap.add_argument("input")
    ap.add_argument("--cvss", default="data/cvss/cve_cvss.csv")
    ap.add_argument("--out", default="output/paths_risk.csv")
    ap.add_argument("--graph", default=None, help="PNG path for the attack-graph figure")
    ap.add_argument("--per-goal", action="store_true",
                    help="also write one figure per goal (<graph>_G1.png, ...)")
    ap.add_argument("--cutoff", type=int, default=9)
    ap.add_argument("--zone-order", default=None,
                    help="comma-separated zone ids, left to right, to override the "
                         "automatic column order (e.g. dmz,corp-lan,mgmt,server-lan,db-zone)")
    args = ap.parse_args()
    zone_order = [z.strip() for z in args.zone_order.split(",")] if args.zone_order else None

    try:
        data = load(args.input)
        validate(data)
    except ValidationError as e:
        print("REJECTED:", e, file=sys.stderr)
        sys.exit(1)

    model = Model(data)
    cvss = load_cvss(args.cvss)
    missing = set(model.all_cves()) - set(cvss)
    if missing:
        print("No CVSS data for:", ", ".join(sorted(missing)))

    t0 = time.time()
    G, results = analyse(model, cvss, cutoff=args.cutoff)
    total = time.time() - t0

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["goal", "host", "priv", "rank", "path_len",
                    "MTAO", "likelihood", "impact", "risk", "path"])
        for gid, r in results.items():
            g = r["goal"]
            if not r["paths"]:
                w.writerow([gid, g["host"], g["privilege"], "-", 0, "", "", "", 0, "NO PATH"])
            for i, p in enumerate(r["paths"], 1):
                w.writerow([gid, g["host"], g["privilege"], i, p["len"],
                            f"{p['mtao']:.2f}", f"{p['likelihood']:.3f}",
                            f"{p['impact']:.2f}", f"{p['risk']:.3f}",
                            " -> ".join(p["path"])])

    print(f"Attack graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
    print("\nPer-goal summary:")
    for gid, r in results.items():
        print(f"  {gid} ({r['goal']['description']}): "
              f"{len(r['paths'])} paths, target risk={r['target_risk']:.3f}, "
              f"{r['seconds']*1000:.1f} ms")
    print(f"Total build + enumeration time: {total*1000:.1f} ms")
    print("Paths & risk ->", args.out)

    if args.graph:
        draw(model, G, results, args.graph, cutoff=args.cutoff, zone_order=zone_order)
        if args.per_goal:
            base, ext = os.path.splitext(args.graph)
            for gid, r in results.items():
                if r["paths"]:
                    draw(model, G, results, f"{base}_{gid}{ext or '.png'}",
                         focus_goal=gid, cutoff=args.cutoff, zone_order=zone_order)


if __name__ == "__main__":
    main()
