import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from loader import load, validate, Model, ValidationError, reachability
from ag import load_cvss, build_graph, enumerate_goal, node

BUDGETS = (0.30, 0.60)
CUTOFF = 9
EPS = 1e-9
ATTACKER = node("guest", "ATTACKER")      # scenario S1
INSIDER = node("user", "H10")             # scenario S2


def service_port(model, host, weakness):
    """Port of the service affected by a CVE or misconfiguration."""
    h = model.hosts[host]
    items = [(v["cve"], v["service"]) for v in h.get("vulnerabilities", [])]
    items += [(m["id"], m["service"]) for m in h.get("misconfigurations", [])]
    service = dict(items)[weakness]
    return next(s["port"] for s in h["services"] if s["name"] == service)


def is_blocked(model, flows, src, dst, port):
    for f_src, f_dst, f_port in flows:
        if (f_port == port
                and f_src in (src, model.zone_of(src))
                and f_dst in (dst, model.zone_of(dst), "*")):
            return True
    return False


class Evaluator:
    def __init__(self, model, cvss, check_ports=True, starts=(ATTACKER, INSIDER)):
        self.model = model
        self.cvss = cvss
        self.check_ports = check_ports
        self.starts = starts
        self.reach = reachability(model)
        self.mitigations = {m["id"]: m for m in model.mitigations}
        self.cache = {}

    def graph(self, chosen=(), cves=(), trusts=(), misconfigs=()):
        """Attack graph after applying mitigations and/or single removals."""
        cves, trusts, misconfigs = set(cves), set(trusts), set(misconfigs)
        flows, slowdown = [], 1.0
        for mid in chosen:
            m = self.mitigations[mid]
            if m["type"] == "patch":
                cves.update(tuple(t) for t in m["targets"])
            elif m["type"] == "remove_trust":
                trusts.update(m["trusts"])
            elif m["type"] == "fix_misconfig":
                misconfigs.update(m["targets"])
            elif m["type"] == "block_flow":
                flows += [tuple(f) for f in m["flows"]]
            elif m["type"] == "scale_time":
                slowdown *= m["factor"]
            # detect_only does not change which steps are possible

        G = build_graph(self.model, self.cvss, removed_cves=cves,
                        removed_trusts=trusts, removed_misconfigs=misconfigs,
                        lambda_factor=slowdown)

        # build_graph checks reachability per host pair only, so remote steps
        # are filtered here on the port of the targeted service.
        drop = []
        for a, b, e in G.edges(data=True):
            src, dst = G.nodes[a]["host"], G.nodes[b]["host"]
            if e["kind"] not in ("cve", "misconfig") or src == dst:
                continue
            port = service_port(self.model, dst, e["cve"])
            closed = self.check_ports and port not in self.reach[src][dst]
            cut = src != "ATTACKER" and is_blocked(self.model, flows, src, dst, port)
            if closed or cut:
                drop.append((a, b))
        G.remove_edges_from(drop)
        return G

    def goals(self, G, start=ATTACKER):
        """{goal id: (target risk, list of paths)}"""
        out = {}
        for g in self.model.goals:
            paths, _ = enumerate_goal(G, start, g["host"], g["privilege"], CUTOFF)
            out[g["id"]] = (paths[0]["risk"] if paths else 0.0, paths)
        return out

    def totals(self, G):
        """(sum of target risks, number of paths) over the scored scenarios."""
        risk, paths = 0.0, 0
        for start in self.starts:
            for r, p in self.goals(G, start).values():
                risk += r
                paths += len(p)
        return round(risk, 9), paths

    def score(self, chosen=()):
        """Cached totals for a selection; lower is better."""
        key = frozenset(chosen)
        if key not in self.cache:
            self.cache[key] = self.totals(self.graph(key))
        return self.cache[key]

    def cost(self, chosen):
        return sum(self.mitigations[m]["cost"] for m in chosen)


def greedy(ev, budget):
    """Repeatedly take the best risk reduction per euro. Paths removed per
    euro is only used when nothing lowers the risk."""
    chosen = []
    while True:
        risk, paths = ev.score(chosen)
        options = []
        for mid, m in ev.mitigations.items():
            if mid in chosen or ev.cost(chosen) + m["cost"] > budget:
                continue
            new_risk, new_paths = ev.score(chosen + [mid])
            d_risk, d_paths = risk - new_risk, paths - new_paths
            if d_risk > EPS or d_paths > 0:
                gain = (max(d_risk, 0) / m["cost"], d_paths / m["cost"])
                options.append((gain, mid))
        if not options:
            return chosen
        chosen.append(max(options)[1])


def maximal_sets(ids, costs, budget):
    """All subsets within budget to which nothing else can be added. Adding a
    mitigation never raises risk, so one of these is always optimal."""
    def walk(i, chosen, spent, cheapest_skipped):
        if i == len(ids):
            if spent + cheapest_skipped > budget:
                yield chosen
            return
        c = costs[ids[i]]
        if spent + c <= budget:
            yield from walk(i + 1, chosen + [ids[i]], spent + c, cheapest_skipped)
        yield from walk(i + 1, chosen, spent, min(cheapest_skipped, c))

    yield from walk(0, [], 0, float("inf"))


def trim(ev, chosen):
    """Drop mitigations that add nothing, most expensive first."""
    kept = list(chosen)
    for mid in sorted(chosen, key=lambda m: ev.cost([m]), reverse=True):
        rest = [m for m in kept if m != mid]
        if ev.score(rest) == ev.score(kept):
            kept = rest
    return kept


def exhaustive(ev, budget):
    """Lowest risk, then fewest paths, then lowest cost."""
    ids = [i for i, m in ev.mitigations.items() if m["type"] != "detect_only"]
    costs = {i: ev.mitigations[i]["cost"] for i in ids}
    best, tied = None, []
    for chosen in maximal_sets(ids, costs, budget):
        s = ev.score(chosen)
        if best is None or s < best:
            best, tied = s, [chosen]
        elif s == best:
            tied.append(chosen)
    return min((trim(ev, c) for c in tied), key=lambda c: (ev.cost(c), sorted(c)))


def single_removals(ev, cvss_score):
    """Effect of removing each CVE, trust or misconfiguration on its own."""
    model = ev.model
    items = []
    for h in model.hosts.values():
        for v in h.get("vulnerabilities", []):
            items.append((f"{v['cve']} on {h['id']}", cvss_score.get(v["cve"], ""),
                          {"cves": [(h["id"], v["cve"])]}))
        for m in h.get("misconfigurations", []):
            items.append((f"{m['id']} on {h['id']}", "", {"misconfigs": [m["id"]]}))
    for t in model.trusts:
        items.append((f"{t['id']} {t['from_host']}->{t['to_host']}", "",
                      {"trusts": [t["id"]]}))

    base_risk, base_paths = ev.score()
    base_s1 = sum(len(p) for _, p in ev.goals(ev.graph()).values())
    rows = []
    for name, score, removal in items:
        G = ev.graph(**removal)
        risk, paths = ev.totals(G)
        rows.append({
            "removed": name,
            "cvss": score,
            "paths_broken_S1": base_s1 - sum(len(p) for _, p in ev.goals(G).values()),
            "paths_broken_all": base_paths - paths,
            "risk_reduction": round(base_risk - risk, 3) + 0.0,
        })
    return sorted(rows, key=lambda r: (-r["paths_broken_all"], -r["risk_reduction"]))


def write_csv(path, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description="MITIGATE - selection under budget")
    ap.add_argument("input")
    ap.add_argument("--cvss", default="data/cvss/cve_cvss.csv")
    ap.add_argument("--outdir", default="output")
    ap.add_argument("--apply", nargs="*", metavar="ID",
                    help="only apply these mitigations and print the risk")
    ap.add_argument("--external-only", action="store_true",
                    help="optimise against S1 only (insider still reported)")
    ap.add_argument("--no-port-check", action="store_true",
                    help="host-pair reachability, same baseline as ag.py")
    args = ap.parse_args()

    try:
        data = load(args.input)
        validate(data)
    except ValidationError as e:
        print("REJECTED:", e, file=sys.stderr)
        sys.exit(1)

    model = Model(data)
    starts = (ATTACKER,) if args.external_only else (ATTACKER, INSIDER)
    ev = Evaluator(model, load_cvss(args.cvss),
                   check_ports=not args.no_port_check, starts=starts)
    with open(args.cvss, newline="", encoding="utf-8") as fh:
        cvss_score = {r["cve"]: float(r["score"]) for r in csv.DictReader(fh)}

    if args.apply is not None:
        unknown = set(args.apply) - set(ev.mitigations)
        if unknown:
            sys.exit(f"Unknown mitigation id(s): {', '.join(sorted(unknown))}")
        G = ev.graph(args.apply)
        for name, start in (("S1", ATTACKER), ("S2", INSIDER)):
            for gid, (risk, paths) in ev.goals(G, start).items():
                print(f"{name} {gid}: risk {risk:.3f}, {len(paths)} paths")
        print(f"Cost: EUR {ev.cost(args.apply):,}")
        return

    total = data.get("total_mitigation_cost", ev.cost(ev.mitigations))
    plans = [("baseline", "none", [])]
    for frac in BUDGETS:
        budget = frac * total
        label = f"{int(frac * 100)}%"
        plans.append((label, "greedy", greedy(ev, budget)))
        plans.append((label, "exhaustive", exhaustive(ev, budget)))

    base = ev.goals(ev.graph())
    base_s2 = ev.goals(ev.graph(), INSIDER)
    rows = []
    for budget, method, chosen in plans:
        G = ev.graph(chosen)
        s1, s2 = ev.goals(G), ev.goals(G, INSIDER)
        print(f"\n{budget} {method}: {sorted(chosen)} EUR {ev.cost(chosen):,}")
        for gid in s1:
            print(f"  {gid}: S1 risk {s1[gid][0]:.3f} ({len(s1[gid][1])} paths)"
                  f"   S2 risk {s2[gid][0]:.3f} ({len(s2[gid][1])} paths)")
            for name, before, after in (("S1", base, s1), ("S2", base_s2, s2)):
                rows.append({
                    "budget": budget, "method": method,
                    "scenario": name, "goal": gid,
                    "risk_before": f"{before[gid][0]:.3f}",
                    "risk_after": f"{after[gid][0]:.3f}",
                    "paths_before": len(before[gid][1]),
                    "paths_after": len(after[gid][1]),
                    "budget_spent": ev.cost(chosen),
                    "selected": " ".join(sorted(chosen)),
                })

    removals = single_removals(ev, cvss_score)
    print("\nMost critical single removals:")
    for r in removals[:5]:
        print(f"  {r['removed']}: {r['paths_broken_all']} paths broken "
              f"({r['paths_broken_S1']} in S1), risk reduced by {r['risk_reduction']:.3f}")

    write_csv(os.path.join(args.outdir, "mitigation_plan.csv"), rows)
    write_csv(os.path.join(args.outdir, "critical_edges.csv"), removals)
    print(f"\nTables written to {args.outdir}/")


if __name__ == "__main__":
    main()
