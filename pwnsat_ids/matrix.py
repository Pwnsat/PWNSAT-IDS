"""Aggregate detections into a technique matrix, per framework.

Each rule declares which framework techniques it maps to (Rule.references()).
This flips that into: per framework, per technique, which detections cover it
-- the shape a matrix view wants. `kind` is kept honest: if any rule marks a
technique `correlated` (our analysis), the technique shows as correlated.
"""
from __future__ import annotations

from collections import defaultdict


def build_matrix(rules) -> dict:
    # framework_value -> technique_id -> {"id","kind","detections":set}
    acc: dict = defaultdict(
        lambda: defaultdict(
            lambda: {"id": None, "kind": "mapped", "detections": set()}
        )
    )
    for rule in rules:
        for ref in rule.references():
            entry = acc[ref.framework.value][ref.identifier]
            entry["id"] = ref.identifier
            if ref.kind == "correlated":
                entry["kind"] = "correlated"
            entry["detections"].add(rule.detection_id)

    out: dict = {}
    for fw_value, techs in acc.items():
        out[fw_value] = [
            {
                "id": t["id"],
                "kind": t["kind"],
                "detections": sorted(t["detections"]),
            }
            for t in techs.values()
        ]
    return out
