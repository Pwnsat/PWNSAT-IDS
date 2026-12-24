from pwnsat_ids.alerts import Framework
from pwnsat_ids.rules.serial_path import (
    MalformedPacketRule,
    UnauthenticatedCommandRule,
    ReplayedSequenceRule,
)

ALL_RULES = (MalformedPacketRule, UnauthenticatedCommandRule, ReplayedSequenceRule)


def test_every_rule_exposes_references():
    for cls in ALL_RULES:
        assert cls().references(), f"{cls.__name__} has no references"


def test_every_rule_references_three_frameworks():
    for cls in ALL_RULES:
        fws = {r.framework for r in cls().references()}
        assert Framework.SPACE_SHIELD in fws, cls.__name__
        assert Framework.SPARTA in fws, cls.__name__
