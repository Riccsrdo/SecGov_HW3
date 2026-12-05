"""Task 2: identify the model elements used for STRIDE analysis."""

import argparse
import sys
from collections import Counter

from loader import load, validate, Model, ValidationError


def enumerate_elements(model):
    """Build a deterministic list of processes, stores, entities and flows."""
    elements = []

    # Each host is represented as a process.
    for host_id, host in sorted(model.hosts.items()):
        elements.append({
            "id": f"process:{host_id}",
            "kind": "process",
            "name": host["name"],
            "host": host_id,
            "zone": host["zone"],
        })

        # Data assets are logical stores associated with their host.
        for asset in sorted(set(host.get("data_assets", []))):
            elements.append({
                "id": f"store:{host_id}:{asset}",
                "kind": "data_store",
                "name": asset,
                "host": host_id,
                "zone": host["zone"],
            })

    # Collect external endpoints once, even if several flows use them.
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
            "zone": "external",
        })

    # Keep the original flow ID and its endpoints.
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
    parser = argparse.ArgumentParser(
        description="Enumerate model elements for STRIDE analysis."
    )
    parser.add_argument("input", help="Path to network.json")
    args = parser.parse_args()

    try:
        data = load(args.input)
        validate(data)
    except ValidationError as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 1

    model = Model(data)
    elements = enumerate_elements(model)
    counts = Counter(element["kind"] for element in elements)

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


if __name__ == "__main__":
    sys.exit(main())
