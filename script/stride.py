"""Prepare STRIDE candidates and their network context.

The script identifies model elements, applies STRIDE applicability
rules and examines service connectivity for each attacker scenario.
Threat-specific feasibility assessment is not yet implemented.
"""

import argparse
import csv
import sys
from collections import Counter, deque
from pathlib import Path

# Reuse Riccardo's loader so that all scripts read and validate
# the network configuration in the same way.
from loader import load, validate, Model, ValidationError, reachability

# Categories considered for each element type.
# This is an applicability check, not proof that an attack is feasible.
APPLICABILITY = {
    "process": ("S", "T", "R", "I", "D", "E"),
    "data_store": ("T", "R", "I", "D"),
    "external_entity": ("S", "R"),
    "data_flow": ("T", "I", "D"),
}

# Each STRIDE category is linked to the security property it violates.
STRIDE = {
    "S": ("Spoofing", "Authentication"),
    "T": ("Tampering", "Integrity"),
    "R": ("Repudiation", "Non-repudiation"),
    "I": ("Information disclosure", "Confidentiality"),
    "D": ("Denial of service", "Availability"),
    "E": ("Elevation of privilege", "Authorization"),
}

# Match each flow protocol to the service names used in network.json.
# The port is taken from the declared service, not guessed from the protocol:
# for example, an HTTP service may run on 80, 8080 or 3000.
PROTOCOL_SERVICES = {
    "HTTPS": {"https"},
    "HTTP": {"http"},
    "MYSQL": {"mysql"},
    "POSTGRESQL": {"postgres"},
    "SSH": {"ssh"},
    "FTP": {"ftp"},
}

def enumerate_elements(model):
    """Collect the four types of elements used in our threat model."""
    elements = []

    # In our model, each host represents a process.
    # Sorting by host ID keeps the output order consistent between runs.
    for host_id, host in sorted(model.hosts.items()):
        elements.append({
            "id": f"process:{host_id}",
            "kind": "process",
            "name": host["name"],
            "host": host_id,
            "zone": host["zone"],
        })

        # The host's data assets become logical data stores.
        # Include the host ID because different hosts may have assets
        # with the same name, such as "user-files".
        # Remove repeated asset names within the same host.
        for asset in sorted(set(host.get("data_assets", []))):
            elements.append({
                "id": f"store:{host_id}:{asset}",
                "kind": "data_store",
                "name": asset,
                "host": host_id,
                "zone": host["zone"],
            })

    # Flow endpoints that are not modelled hosts are treated as external
    # entities. In the supplied JSON, these are the customer, partner
    # and employee entities identified by the "ext-" prefix.
    # The set avoids adding an entity twice if it appears in several flows.
    external_ids = sorted({
        endpoint
        for flow in model.flows
        for endpoint in (flow["src"], flow["dst"])
        if endpoint not in model.hosts
    })

    for entity_id in external_ids:
        elements.append({
            "id": f"entity:{entity_id}",
            "kind": "external_entity",
            "name": entity_id,

            # "external" is a label for this element, not an additional
            # network zone or a claim that the entity is an attacker.
            "zone": "external",
        })

    # Keep each flow's original ID, endpoints and protocol.
    # These details will help us describe threats and identify which
    # flows cross trust boundaries in the next development step.
    for flow in sorted(model.flows, key=lambda item: item["id"]):
        elements.append({
            "id": f"flow:{flow['id']}",
            "kind": "data_flow",
            "name": flow["data"],
            "src": flow["src"],
            "dst": flow["dst"],
            "protocol": flow["protocol"],
        })

    return elements

def build_candidates(elements):
    """Associate each element with its applicable STRIDE categories."""
    candidates = []

    for element in elements:
        # Consider only the categories allowed for this element type.
        for letter in APPLICABILITY[element["kind"]]:
            category, security_property = STRIDE[letter]

            candidates.append({
                "id": f"TH{len(candidates) + 1:03d}",
                "element": element["id"],
                "element_type": element["kind"],
                "stride": category,
                "violated_property": security_property,
            })

    return candidates

def network_context(model):
    """Describe service connectivity from each attacker starting point."""
    reach = reachability(model)
    service_links = {}

    # A firewall opening is useful only if the destination actually
    # runs a service on that port. Port 0 represents local components,
    # such as the kernel, not remotely accessible network services.
    for source, targets in reach.items():
        service_links[source] = {}

        for target, allowed_ports in targets.items():
            services = [
                service["name"]
                for service in model.hosts[target]["services"]
                if service["port"] > 0
                and service["port"] in allowed_ports
            ]

            if services:
                service_links[source][target] = sorted(set(services))

    contexts = {}

    # Evaluate each starting point separately. The external attacker
    # and the attacker already on H10 do not have the same access.
    for scenario in model.data.get("attacker_scenarios", []):
        if scenario.get("entry_host") in model.hosts:
            origin = scenario["entry_host"]
        elif scenario.get("entry_zone") == "internet":
            origin = "ATTACKER"
        else:
            raise ValidationError(
                f"Unsupported starting point: {scenario['id']}"
            )

        # Explore permitted service links.
        # This gives potential network routes, not verified exploit paths:
        # continuing from an intermediate host would require control of it.
        visited = {origin}
        pending = deque([origin])

        # Keep one network route for each host so we can explain
        # how it enters the analysis. This is not a verified exploit path.
        routes = {origin: [origin]}

        while pending:
            source = pending.popleft()

            for target in service_links.get(source, {}):
                if target not in visited:
                    visited.add(target)
                    routes[target] = routes[source] + [target]
                    pending.append(target)

        contexts[scenario["id"]] = {
            "origin": origin,
            "direct": service_links.get(origin, {}),
            "potential": sorted(visited.intersection(model.hosts)),
            "routes": routes,
        }

    return contexts

def flow_issue(model, flow, reach):
    """Return a review reason if the flow cannot be supported by the model."""

    # This version checks flows whose destination is one of our hosts.
    # An external destination needs a different outbound-service analysis.
    if flow["dst"] not in model.hosts:
        return (
            "External destination: outbound service matching "
            "is not implemented."
        )

    # Find which destination service should implement this protocol.
    service_names = PROTOCOL_SERVICES.get(flow["protocol"].upper())

    if service_names is None:
        return (
            f"Unknown protocol-to-service rule: {flow['protocol']}."
        )

    # Collect the actual ports of matching services on the destination.
    # Port 0 is excluded because it represents a local component.
    destination = model.hosts[flow["dst"]]
    target_ports = {
        service["port"]
        for service in destination["services"]
        if service["name"].lower() in service_names
        and service["port"] > 0
    }

    if not target_ports:
        return (
            f"{flow['protocol']} flow to {flow['dst']}, but no matching "
            "destination service is declared. Clarify the model."
        )

    # For ext-* entities, use Internet firewall permissions.
    # This is a connectivity assumption, not a claim that the entity
    # itself is an attacker.
    source = (
        flow["src"]
        if flow["src"] in model.hosts
        else "ATTACKER"
    )

    allowed_ports = reach.get(source, {}).get(flow["dst"], set())

    # At least one matching service port must be permitted.
    if not target_ports.intersection(allowed_ports):
        return (
            "The declared flow has no matching firewall "
            "permission for its service."
        )

    # An empty string means that these consistency checks passed.
    # It does not mean that the flow is secure.
    return ""

def boundary_crossings(model, route):
    """Describe the zone changes along a flow or potential network route."""
    zones = []

    for host in route:
        if host in model.hosts:
            zones.append(model.zone_of(host))
        elif host == "ATTACKER":
            zones.append("internet")
        else:
            zones.append("external")

    # Compare consecutive zones. A boundary exists whenever the zone changes,
    # even if both zones are marked as trusted.
    crossings = [
        f"{source_zone} -> {target_zone}"
        for source_zone, target_zone in zip(zones, zones[1:])
        if source_zone != target_zone
    ]

    return "; ".join(crossings) or "none on this modelled route"

def access_context(model, contexts, targets):
    """Explain one potential access route per scenario for the element."""
    descriptions = []
    boundaries = []

    for scenario_id, context in contexts.items():
        routes = [
            context["routes"][host]
            for host in targets
            if host in context["routes"]
        ]

        if not routes:
            continue

        # Use a shortest available route to keep the explanation readable.
        route = min(routes, key=lambda item: (len(item), item))

        if len(route) == 1:
            text = f"{scenario_id}: initial access on {route[0]}"
        elif len(route) == 2:
            text = (
                f"{scenario_id}: service connectivity via "
                f"{' -> '.join(route)}"
            )
        else:
            text = (
                f"{scenario_id}: potential route {' -> '.join(route)}; "
                "intermediate host compromise would be required"
            )

        descriptions.append(text)
        boundaries.append(
            f"{scenario_id}: {boundary_crossings(model, route)}"
        )

    return " | ".join(descriptions), " | ".join(boundaries)

def threat_description(model, element, category):
    """Describe the possible effect and its prerequisite."""
    kind = element["kind"]
    name = element["name"]

    if kind == "process":
        host_id = element["host"]
        host = model.hosts[host_id]

        effects = {
            "Spoofing": (
                "impersonate a legitimate account or the service "
                "if credentials or identity checks are compromised"
            ),
            "Tampering": (
                "alter application operations or configuration "
                "if write access is gained"
            ),
            "Repudiation": (
                "deny actions if audit records fail to bind "
                "the actor to those actions"
            ),
            "Information disclosure": (
                "read application data if access controls fail "
                "or sufficient access is gained"
            ),
            "Denial of service": (
                "interrupt the service if an exploitable availability "
                "weakness or sufficient resource exhaustion is possible"
            ),
            "Elevation of privilege": (
                "gain permissions above the starting level if a suitable "
                "privilege-escalation weakness is exploitable"
            ),
        }

        assets = (
            ", ".join(host.get("data_assets", []))
            or "no data assets specified"
        )

        return (
            f"On {host_id} ({name}, criticality "
            f"{host['criticality']}/5), an attacker could "
            f"{effects[category]}. Assets: {assets}."
        )

    if kind == "data_store":
        effects = {
            "Tampering": (
                "change or delete records if write access is obtained"
            ),
            "Repudiation": (
                "deny data changes if attributable audit evidence "
                "is missing or can be altered"
            ),
            "Information disclosure": (
                "read or copy protected records "
                "if unauthorised read access is obtained"
            ),
            "Denial of service": (
                "make the data unavailable if deletion, locking "
                "or exhaustion is possible"
            ),
        }

        return (
            f"For logical store '{name}' on {element['host']}, "
            f"an attacker could {effects[category]}. "
            "The store is accessed through its host/application, "
            "not treated as a separate network service."
        )

    if kind == "external_entity":
        if category == "Spoofing":
            return (
                f"An attacker could impersonate '{name}' in its "
                "declared interactions if that identity's credentials "
                "or authentication checks are compromised."
            )

        return (
            f"The actor using identity '{name}' could deny a transaction "
            "if the system lacks adequate evidence linking the "
            "identity to the action."
        )

    # The remaining element type is a data flow.
    effects = {
        "Tampering": (
            "change the payload before sending or after reception "
            "if a participating endpoint is compromised "
            "with sufficient permissions"
        ),
        "Information disclosure": (
            "read the plaintext at a participating endpoint "
            "if that endpoint is compromised "
            "with sufficient permissions"
        ),
        "Denial of service": (
            "interrupt delivery if the destination service "
            "can be disrupted or overwhelmed"
        ),
    }

    text = (
        f"Flow {element['id']} carries '{name}' from "
        f"{element['src']} to {element['dst']} using "
        f"{element['protocol']}. An attacker could {effects[category]}."
    )

    if (
        element["protocol"].upper() in {"HTTPS", "SSH"}
        and category != "Denial of service"
    ):
        text += (
            " This does not assume that transport encryption is broken."
        )

    return text

def assess_candidates(model, elements, candidates, contexts):
    """Check scope and record why each candidate is retained or set aside."""
    by_id = {element["id"]: element for element in elements}
    reach = reachability(model)

    accepted = []
    review = []

    for candidate in candidates:
        element = by_id[candidate["element"]]
        kind = element["kind"]

        issues = []
        targets = set()

        if kind in {"process", "data_store"}:
            targets.add(element["host"])

        elif kind == "data_flow":
            issue = flow_issue(model, element, reach)

            if issue:
                issues.append(issue)

            targets.update(
                host
                for host in (element["src"], element["dst"])
                if host in model.hosts
            )

        else:
            # Assess external identities through their declared interactions.
            for flow in model.flows:
                if element["name"] in (flow["src"], flow["dst"]):
                    issue = flow_issue(model, flow, reach)

                    if issue:
                        issues.append(issue)
                    else:
                        targets.update(
                            host
                            for host in (flow["src"], flow["dst"])
                            if host in model.hosts
                        )

        context, boundaries = access_context(
            model, contexts, targets
        )

        if issues and (kind == "data_flow" or not targets):
            status = "model_conflict"
            reason = " ".join(sorted(set(issues)))

        elif not context:
            status = "outside_modelled_access"
            reason = (
                "No service-connectivity route from S1/S2, or initial "
                "host access, supports this element in the supplied model. "
                "This does not prove safety against other attackers "
                "or missing connectivity."
            )

        else:
            status = "conditional"
            reason = (
                "Element type and network scope permit further analysis. "
                "The description states prerequisites not established "
                "by this JSON."
            )

            # For a flow, show the boundary between its actual endpoints.
            if kind == "data_flow":
                boundaries = boundary_crossings(
                    model, [element["src"], element["dst"]]
                )

            elif kind == "external_entity":
                boundaries = "; ".join(sorted({
                    boundary_crossings(
                        model, [flow["src"], flow["dst"]]
                    )
                    for flow in model.flows
                    if element["name"] in (flow["src"], flow["dst"])
                    and not flow_issue(model, flow, reach)
                }))

            accepted.append({
                "id": candidate["id"],
                "element": candidate["element"],
                "stride": candidate["stride"],
                "violated_property": candidate["violated_property"],
                "description": (
                    "CONDITIONAL THREAT: "
                    + threat_description(
                        model, element, candidate["stride"]
                    )
                    + " Network context: "
                    + context
                    + ". Connectivity alone does not establish "
                    "exploitation or a control failure."
                ),
                "trust_boundary_crossed": boundaries,
            })

        # Keep every candidate in the review, including those not retained.
        review.append({
            "id": candidate["id"],
            "element": candidate["element"],
            "stride": candidate["stride"],
            "status": status,
            "reason": reason,
        })

    return accepted, review

def write_csv(path, rows, fields):
    """Save rows as CSV, creating the destination folder if necessary."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    # UTF-8 with BOM helps Excel recognise the file encoding.
    # newline="" lets the CSV module handle line endings correctly.
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)

        writer.writeheader()
        writer.writerows(rows)

def main():
    # The input path is supplied when running the script, for example:
    # python script/stride.py network.json
    parser = argparse.ArgumentParser(
        description="Enumerate model elements for STRIDE analysis."
    )
    parser.add_argument("input", help="Path to network.json")

    parser.add_argument(
        "--out",
        default="output/threat_table.csv",
        help="Destination of the conditional threat table",
    )

    parser.add_argument(
        "--review",
        default="output/threat_review.csv",
        help="Destination of the complete candidate review",
    )

    args = parser.parse_args()

    # Load the file and apply the existing loader's validation rules.
    # If the loader reports a problem, stop and show its error message.
    try:
        data = load(args.input)
        validate(data)
    except ValidationError as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 1

    # Use the shared model to collect the elements, then count how
    # many belong to each type.
    model = Model(data)
    elements = enumerate_elements(model)
    counts = Counter(element["kind"] for element in elements)

    # This summary checks what we extracted from the configuration.
    # These are element counts, not threat counts.
    print("Model elements identified:")
    for kind in (
        "process",
        "data_store",
        "external_entity",
        "data_flow",
    ):
        print(f"  {kind}: {counts[kind]}")

    print(f"Total: {len(elements)}")

    # Generate candidates and show their distribution by STRIDE category.
    candidates = build_candidates(elements)
    threat_counts = Counter(
        candidate["stride"] for candidate in candidates
    )

    print("\nSTRIDE candidates:")
    for category, _ in STRIDE.values():
        print(f"  {category}: {threat_counts[category]}")

    print(f"Total candidates: {len(candidates)}")
    print("These candidates still require a feasibility assessment.")

    try:
        contexts = network_context(model)
    except ValidationError as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 1

    print("\nNetwork context:")

    for scenario_id, context in contexts.items():
        direct_hosts = ", ".join(sorted(context["direct"])) or "none"

        print(f"{scenario_id} - starting point: {context['origin']}")
        print(
            f"  Direct service access ({len(context['direct'])} hosts): "
            f"{direct_hosts}"
        )
        print(
            "  Hosts on potential network routes "
            f"(including the starting host, if internal): "
            f"{len(context['potential'])}"
        )

    print("Network routes do not prove successful exploitation.")

    # Review the declared flows separately from the potential network routes.
    reach = reachability(model)
    consistent_flows = 0
    review_flows = 0

    print("\nData-flow consistency:")

    for flow in sorted(model.flows, key=lambda item: item["id"]):
        issue = flow_issue(model, flow, reach)
        boundary = boundary_crossings(
            model,
            [flow["src"], flow["dst"]],
        )

        if issue:
            review_flows += 1
            print(f"  {flow['id']}: REVIEW - {issue}")
        else:
            consistent_flows += 1
            print(f"  {flow['id']}: OK - {boundary}")

    print(f"Consistent flows: {consistent_flows}")
    print(f"Flows requiring review: {review_flows}")

    threats, review = assess_candidates(
        model, elements, candidates, contexts
    )

    try:
        input_path = Path(args.input).resolve()
        threat_path = Path(args.out).resolve()
        review_path = Path(args.review).resolve()

        # Prevent accidental replacement of the input or one output
        # with the other if custom paths are supplied.
        if threat_path == review_path:
            raise ValueError(
                "The threat table and candidate review need different paths."
            )

        if input_path in {threat_path, review_path}:
            raise ValueError(
                "An output file must not overwrite the input model."
            )

        write_csv(
            threat_path,
            threats,
            [
                "id",
                "element",
                "stride",
                "violated_property",
                "description",
                "trust_boundary_crossed",
            ],
        )

        write_csv(
            review_path,
            review,
            [
                "id",
                "element",
                "stride",
                "status",
                "reason",
            ],
        )

    except (OSError, ValueError) as error:
        print(f"EXPORT FAILED: {error}", file=sys.stderr)
        return 1

    statuses = Counter(row["status"] for row in review)

    print("\nThreat assessment:")
    print(f"Conditional threats: {len(threats)}")
    print(
        f"Outside modelled access: "
        f"{statuses['outside_modelled_access']}"
    )
    print(
        f"Model conflicts requiring review: "
        f"{statuses['model_conflict']}"
    )
    print(f"Total candidates reviewed: {len(review)}")
    print(f"Threat table saved to: {args.out}")
    print(f"Candidate review saved to: {args.review}")

    # Show one complete example before adding CSV export.
    if threats:
        example = threats[0]
        print("\nExample threat:")
        print(f"ID: {example['id']}")
        print(f"Element: {example['element']}")
        print(f"STRIDE: {example['stride']}")
        print(f"Description: {example['description']}")
        print(
            f"Trust boundaries: "
            f"{example['trust_boundary_crossed']}"
        )

    return 0


# Run the command-line interface only when this file is executed directly.
# Importing it from a test will not automatically run main().
if __name__ == "__main__":
    sys.exit(main())
