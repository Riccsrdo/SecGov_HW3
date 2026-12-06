"""Prepare STRIDE candidates and their network context.

The script identifies model elements, applies STRIDE applicability
rules and examines service connectivity for each attacker scenario.
Threat-specific feasibility assessment is not yet implemented.
"""

import argparse
import sys
from collections import Counter, deque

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

        while pending:
            source = pending.popleft()

            for target in service_links.get(source, {}):
                if target not in visited:
                    visited.add(target)
                    pending.append(target)

        contexts[scenario["id"]] = {
            "origin": origin,
            "direct": service_links.get(origin, {}),
            "potential": sorted(visited.intersection(model.hosts)),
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

def main():
    # The input path is supplied when running the script, for example:
    # python script/stride.py network.json
    parser = argparse.ArgumentParser(
        description="Enumerate model elements for STRIDE analysis."
    )
    parser.add_argument("input", help="Path to network.json")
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

    return 0


# Run the command-line interface only when this file is executed directly.
# Importing it from a test will not automatically run main().
if __name__ == "__main__":
    sys.exit(main())
