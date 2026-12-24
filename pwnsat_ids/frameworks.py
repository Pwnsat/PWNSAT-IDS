"""Metadata for the threat frameworks the IDS references:
SPARTA, MITRE ATT&CK for ICS, and ESA Space Shield.
"""
from __future__ import annotations

from .alerts import Framework

FRAMEWORK_META: dict[Framework, dict] = {
    Framework.SPARTA: {
        "name": "SPARTA",
        "url": "https://sparta.aerospace.org",
    },
    Framework.ATTACK_ICS: {
        "name": "MITRE ATT&CK for ICS",
        "url": "https://attack.mitre.org/matrices/ics/",
    },
    Framework.ATTACK_ENTERPRISE: {
        "name": "MITRE ATT&CK Enterprise",
        "url": "https://attack.mitre.org/matrices/enterprise/",
    },
    Framework.SPACE_SHIELD: {
        "name": "ESA Space Shield",
        "url": "https://spaceshield.esa.int",
    },
}
