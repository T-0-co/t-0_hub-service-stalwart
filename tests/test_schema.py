"""Names used by the admin tools versus the schemas of Stalwart 0.16.27 and 1.3.2 (scripts/check_schema.py)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_schema", ROOT / "scripts" / "check_schema.py")
check_schema = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_schema)

SCHEMAS = json.loads(check_schema.FIXTURE.read_text())


@pytest.mark.parametrize("version", ["0.16", "1.x"])
def test_every_used_name_exists(version):
    schema = SCHEMAS[version]
    assert check_schema.is_v1(schema) == (version == "1.x")
    assert check_schema.problems(schema) == []
    assert check_schema.unlisted(schema) == []


def test_every_rename_is_real_and_needed():
    """Each entry of compat.RENAMED exists under exactly one name per version."""
    for type_, names in check_schema.RENAMED.items():
        old, new = (set(SCHEMAS[v]["fields"][type_]) for v in ("0.16", "1.x"))
        for v1_name, v0_name in names.items():
            assert v1_name in new and v0_name not in new, (type_, v1_name)
            assert v0_name in old and v1_name not in old, (type_, v0_name)
