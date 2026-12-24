"""Rule sets, one module per traffic path.

This release ships the serial/USB path only: attacks 00-07 and the ISL
attacks 18-23. The RF and HTTP paths are designed but not built; see the
README for why they are absent rather than stubbed.
"""

from .isl_path import build_isl_rules
from .serial_path import build_serial_rules


def build_all_rules():
    """Every rule the release ships: the serial/USB path plus the ISL rules
    (18-21) that the firmware's event channels can feed today."""
    return build_serial_rules() + build_isl_rules()


__all__ = ["build_serial_rules", "build_isl_rules", "build_all_rules"]
