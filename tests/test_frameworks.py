from pwnsat_ids.alerts import Framework
from pwnsat_ids.frameworks import FRAMEWORK_META


def test_space_shield_exists():
    assert Framework.SPACE_SHIELD.value == "space-shield"


def test_every_framework_has_name_and_url():
    for fw in Framework:
        meta = FRAMEWORK_META[fw]
        assert meta["name"]
        assert meta["url"].startswith("http")
