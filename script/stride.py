"""Prepare the network elements that will be analysed with STRIDE.

This first version identifies the elements and prints a summary.
Threat generation will be added in the next development step.
"""

import argparse
import sys
from collections import Counter

# Reuse Riccardo's loader so that all scripts read and validate
# the network configuration in the same way.
from loader import load, validate, Model, ValidationError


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
    return 0


# Run the command-line interface only when this file is executed directly.
# Importing it from a test will not automatically run main().
if __name__ == "__main__":
    sys.exit(main())
