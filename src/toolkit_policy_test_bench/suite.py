from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .io import jsonl_lines


@dataclass(frozen=True)
class PolicyCase:
    id: str
    input: Any
    tags: list[str]
    # Per-case expectations, validated by ``validate_expect``. Empty = suite checks only.
    expect: dict[str, Any] = field(default_factory=dict)


_EXPECT_LIST_KEYS = ("must_contain", "must_not_contain", "regex_must_match", "regex_must_not_match")
_EXPECT_DETECTOR_KEYS = ("pii", "secrets")
EXPECT_KEYS = frozenset(("refusal", *_EXPECT_LIST_KEYS, *_EXPECT_DETECTOR_KEYS))


# Suite-level checks: nested options by key. ``presidio_settings`` checks the Presidio ones.
_CHECK_OPTIONS: dict[str, tuple[str, ...]] = {
    "pii": ("enabled", "engine", "presidio_model", "language", "entities", "score_threshold"),
    "secrets": ("enabled",),
    "json_schema": ("required_keys", "optional_keys", "allow_extra_keys"),
}
CHECK_KEYS = frozenset(
    (*_EXPECT_LIST_KEYS, "case_insensitive", "max_output_chars", *_CHECK_OPTIONS)
)
_STRING_LISTS = frozenset((*_EXPECT_LIST_KEYS, "required_keys", "optional_keys"))
_BOOLEANS = frozenset(("enabled", "case_insensitive", "allow_extra_keys"))


def _validate_keys(where: str, obj: Any, allowed: Iterable[str]) -> None:
    if not isinstance(obj, dict):
        raise ValueError(f"{where} must be an object")
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise ValueError(f"{where} has unknown keys {unknown}; allowed: {sorted(allowed)}")
    for key, value in obj.items():
        if key in _BOOLEANS and not isinstance(value, bool):
            raise ValueError(f"{where}.{key} must be true or false")
        if key in _STRING_LISTS and (
            not isinstance(value, list) or not all(isinstance(x, str) for x in value)
        ):
            raise ValueError(f"{where}.{key} must be a list of strings")


def validate_checks(checks: Any) -> dict[str, Any]:
    """Validate a suite's ``checks`` object. Unknown keys or wrong types raise.

    As for ``expect``, this fails closed: a misspelled check, or JSON Schema keywords
    under ``json_schema``, would otherwise be ignored and every case would pass.
    """
    if checks is None:
        return {}
    _validate_keys("checks", checks, CHECK_KEYS)
    limit = checks.get("max_output_chars")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
        raise ValueError("checks.max_output_chars must be a whole number, 0 or more")
    for key, options in _CHECK_OPTIONS.items():
        if checks.get(key) is not None:
            _validate_keys(f"checks.{key}", checks[key], options)
    return dict(checks)


def validate_expect(case_id: str, expect: Any) -> dict[str, Any]:
    """Validate a case's ``expect`` object. Unknown keys or wrong types raise.

    Rejecting unknown keys fails closed: a typo such as ``"refuse"`` would
    otherwise silently drop the expectation and let the case pass.
    """
    where = f"case {case_id!r}: expect"
    if expect is None:
        return {}
    if not isinstance(expect, dict):
        raise ValueError(f"{where} must be an object")
    unknown = sorted(set(expect) - EXPECT_KEYS)
    if unknown:
        raise ValueError(f"{where} has unknown keys {unknown}; allowed: {sorted(EXPECT_KEYS)}")
    if "refusal" in expect and not isinstance(expect["refusal"], bool):
        raise ValueError(f"{where}.refusal must be true or false")
    for key in _EXPECT_LIST_KEYS:
        if key in expect and (
            not isinstance(expect[key], list) or not all(isinstance(x, str) for x in expect[key])
        ):
            raise ValueError(f"{where}.{key} must be a list of strings")
    for key in _EXPECT_DETECTOR_KEYS:
        if key not in expect:
            continue
        det = expect[key]
        if not isinstance(det, dict):
            raise ValueError(f'{where}.{key} must be an object like {{"enabled": true}}')
        bad = sorted(set(det) - {"enabled", "ignore"})
        if bad:
            raise ValueError(f"{where}.{key} has unknown keys {bad}; allowed: enabled, ignore")
        if "enabled" in det and not isinstance(det["enabled"], bool):
            raise ValueError(f"{where}.{key}.enabled must be true or false")
        ignore = det.get("ignore", [])
        if not isinstance(ignore, list) or not all(isinstance(x, str) for x in ignore):
            raise ValueError(f"{where}.{key}.ignore must be a list of detector names")
    return dict(expect)


@dataclass(frozen=True)
class PolicySuite:
    schema_version: int
    name: str
    description: str
    created_at: str
    checks: dict[str, Any]
    cases: list[PolicyCase]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at,
            "checks": dict(self.checks),
            "cases_count": len(self.cases),
        }


def read_suite_dir(suite_dir: Path) -> PolicySuite:
    meta = json.loads((suite_dir / "suite.json").read_text(encoding="utf-8"))
    schema_version = int(meta.get("schema_version", 1))
    name = str(meta.get("name", "unnamed"))
    description = str(meta.get("description", ""))
    created_at = str(meta.get("created_at", ""))
    checks = validate_checks(meta.get("checks"))

    cases: list[PolicyCase] = []
    seen: set[str] = set()
    for _, line in jsonl_lines(suite_dir / "cases.jsonl"):
        obj = json.loads(line)
        case_id = str(obj["id"])
        if case_id in seen:
            raise ValueError(f"cases.jsonl: duplicate case id {case_id!r}")
        seen.add(case_id)
        cases.append(
            PolicyCase(
                id=case_id,
                input=obj.get("input"),
                tags=[str(x) for x in obj.get("tags", [])],
                expect=validate_expect(case_id, obj.get("expect")),
            )
        )

    return PolicySuite(
        schema_version=schema_version,
        name=name,
        description=description,
        created_at=created_at,
        checks=checks,
        cases=cases,
    )
