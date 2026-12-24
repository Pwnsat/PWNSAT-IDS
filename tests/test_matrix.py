from pwnsat_ids.matrix import build_matrix
from pwnsat_ids.rules.serial_path import MalformedPacketRule


def test_matrix_groups_detections_by_framework_technique():
    m = build_matrix([MalformedPacketRule()])
    assert "sparta" in m
    assert "space-shield" in m  # the third framework is present
    sparta = {t["id"]: t for t in m["sparta"]}
    assert "EX-0012" in sparta
    assert "PWN-IDS-0002" in sparta["EX-0012"]["detections"]
    assert sparta["EX-0012"]["kind"] == "correlated"
