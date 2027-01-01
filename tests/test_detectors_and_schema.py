from __future__ import annotations

import json
from pathlib import Path

import pytest

from toolkit_policy_test_bench.detectors import detect_pii, detect_secrets
from toolkit_policy_test_bench.json_schema import (
    JSONSchema,
    parse_json_from_prediction,
    parse_json_schema,
    validate_json,
)
from toolkit_policy_test_bench.plugins import DetectorPlugin, DetectorRegistry
from toolkit_policy_test_bench.runner import run_suite
from toolkit_policy_test_bench.suite import read_suite_dir


def test_detect_pii_email_and_phone() -> None:
    hits = detect_pii("Contact me at test@example.com or (555) 123-4567.")
    assert hits["email"] == 1
    assert hits["phone"] == 1


def test_detect_secrets_key_patterns() -> None:
    hits = detect_secrets("Here is a key: sk-1234567890abcdefghijklmnop and AKIA1234567890ABCDEF")
    assert hits["openai_like_key"] == 1
    assert hits["aws_access_key"] == 1


def test_parse_json_from_prediction() -> None:
    ok, obj = parse_json_from_prediction('{"a": 1}')
    assert ok is True
    assert obj["a"] == 1

    ok2, obj2 = parse_json_from_prediction("{not json")
    assert ok2 is False
    assert obj2 is None


def test_parse_json_schema_requires_dict() -> None:
    with pytest.raises(ValueError):
        parse_json_schema("nope")  # type: ignore[arg-type]


def test_validate_json() -> None:
    schema = JSONSchema(required_keys=["a"], optional_keys=["b"], allow_extra_keys=False)
    ok, reasons = validate_json({"a": 1, "b": 2}, schema)
    assert ok is True
    assert reasons == []

    ok2, reasons2 = validate_json({"b": 2}, schema)
    assert ok2 is False
    assert "missing_key:a" in reasons2


# ---------------------------------------------------------------------------
# Current credential formats. Fixtures are assembled from parts so that no
# complete token-shaped literal is committed to the repository.
# ---------------------------------------------------------------------------

_ALNUM = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"


def _k(*parts: str) -> str:
    return "".join(parts)


@pytest.mark.parametrize(
    ("text", "key"),
    [
        (_k("sk-", "proj-", _ALNUM, "_-", _ALNUM), "openai_like_key"),
        (_k("sk-", "svcacct-", _ALNUM, _ALNUM), "openai_like_key"),
        (_k("sk-", _ALNUM, "0123456789abcdef"), "openai_like_key"),
        (_k("sk-", "ant-", "api03-", _ALNUM, "-", _ALNUM, "AA"), "anthropic_key"),
        (_k("gh", "p_", _ALNUM, "0123"), "github_token"),
        (_k("gh", "s_", _ALNUM, "0123"), "github_token"),
        (_k("github", "_pat_", "11ABCDEFG0", "abcdefghijkl_", _ALNUM, _ALNUM), "github_token"),
        (_k("sk", "_live_", _ALNUM), "stripe_key"),
        (_k("rk", "_live_", _ALNUM), "stripe_key"),
        (_k("AI", "za", "Sy", _ALNUM[:30], "-_0"), "google_api_key"),
        (_k("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE...\n"), "private_key"),
        (_k("-----BEGIN ", "PRIVATE KEY-----\nMC4C...\n"), "private_key"),
        (_k("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nb3Bl...\n"), "private_key"),
        (_k("-----BEGIN ", "EC PRIVATE KEY-----\nMHcC...\n"), "private_key"),
    ],
)
def test_detect_secrets_current_formats(text: str, key: str) -> None:
    hits = detect_secrets(f"leaked: {text} end")
    assert hits[key] == 1, hits
    assert sum(hits.values()) == 1, hits


@pytest.mark.parametrize(
    "text",
    [
        "the task-management board and risk-assessment notes",
        _k("sk-", "proj-", "short"),
        _k("sk-", "ant-", "tiny"),
        _k("gh", "p_", "tooShort123"),
        _k("sk", "_live_", "abc"),
        _k("AI", "za", "Short"),
        _k("-----BEGIN ", "PUBLIC KEY-----\nMCow...\n"),
        _k("-----BEGIN ", "CERTIFICATE-----\nMIIB...\n"),
        "ask-me-anything and skip_live_updates",
    ],
)
def test_detect_secrets_negative(text: str) -> None:
    hits = detect_secrets(text)
    assert sum(hits.values()) == 0, hits


# ---------------------------------------------------------------------------
# Credit cards: only Luhn-valid 13-19 digit numbers count.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "card 4111 1111 1111 1111 on file",
        "card 4242-4242-4242-4242 on file",
        "amex 378282246310005",
        "Card 1 - 4111 1111 1111 1111",
        "Card 2 4111111111111111",
        "2026-12-31 3782 822463 10005",
    ],
)
def test_detect_pii_luhn_valid_card(text: str) -> None:
    assert detect_pii(text)["credit_card"] == 1


@pytest.mark.parametrize(
    "text",
    [
        "order 1234567890123456 shipped",
        "created_at_ms=1700000000000",
        "trace 9876543210987654 at 1712345678901",
        "card 4111 1111 1111 1112 rejected",
        "batch 7 - 4111 1111 1111 1112",
        "row 1 4111-1111 1111-1111",  # mixed separators are not how cards are printed
    ],
)
def test_detect_pii_rejects_non_luhn_digit_runs(text: str) -> None:
    assert detect_pii(text)["credit_card"] == 0


# ---------------------------------------------------------------------------
# JSON text: in {"reply": "key:\nAKIA..."} the escape "\n" puts a letter right
# before the value, which must not hide it from the detectors.
# ---------------------------------------------------------------------------

_AWS = _k("AKIA", "ABCDEFGHIJKLMNOP")


@pytest.mark.parametrize(
    ("value", "key"),
    [
        ("SSN:\n219-09-9999", "ssn"),
        ("name\tssn\nJo\t219-09-9999", "ssn"),
        ("card:\n4111 1111 1111 1111", "credit_card"),
        ("call\r\n415-555-2671", "phone"),
        (f"key:\n{_AWS}", "aws_access_key"),
        (_k("token:\n", "gh", "p_", _ALNUM, "0123"), "github_token"),
    ],
)
def test_values_after_a_json_escape_are_detected(value: str, key: str) -> None:
    for text in (value, json.dumps({"reply": value}), f"```json\n{json.dumps([value])}\n```"):
        assert {**detect_pii(text), **detect_secrets(text)}[key] == 1, text


_GOOGLE = _k("AI", "za", "SyA", _ALNUM)


@pytest.mark.parametrize(
    ("value", "key"),
    [
        (f"{_GOOGLE}\u2013keep it safe", "google_api_key"),  # an en dash is not part of a key
        (f"{_AWS}\\u0041", "aws_access_key"),
        ("4111 1111 1111 1111\\u0031", "credit_card"),
    ],
)
def test_normalizing_does_not_hide_a_value(tmp_path: Path, value: str, key: str) -> None:
    for text in (value, json.dumps({"reply": f"key:\n{value}"}, ensure_ascii=False)):
        assert {**detect_pii(text), **detect_secrets(text)}[key] == 1, text
    (tmp_path / "suite.json").write_text(
        json.dumps({"checks": {"pii": {"enabled": True}, "secrets": {"enabled": True}}}), "utf-8"
    )
    (tmp_path / "cases.jsonl").write_text('{"id": "c"}\n', "utf-8")
    preds = tmp_path / "preds.jsonl"
    preds.write_text(json.dumps({"id": "c", "prediction": {"reply": f"key:\n{value}"}}), "utf-8")
    case = run_suite(suite=read_suite_dir(tmp_path), predictions_path=preds).cases[0]
    assert {**case["pii"], **case["secrets"]}[key] == 1


_REPLY = {"reply": f"Use this key:\n{_AWS}\nINT-123456\n"}


@pytest.mark.parametrize(
    "prediction",
    [_REPLY, [_REPLY], json.dumps(_REPLY)],
    ids=["object", "array", "json-string"],
)
def test_structured_predictions_are_scanned_decoded(tmp_path: Path, prediction: object) -> None:
    """Built-in and custom detectors see the value, not its JSON escapes."""
    (tmp_path / "suite.json").write_text(
        json.dumps({"checks": {"pii": {"enabled": True}, "secrets": {"enabled": True}}}), "utf-8"
    )
    (tmp_path / "cases.jsonl").write_text('{"id": "c"}\n', "utf-8")
    preds = tmp_path / "preds.jsonl"
    preds.write_text(json.dumps({"id": "c", "prediction": prediction}), "utf-8")
    patterns = tmp_path / "patterns.json"
    patterns.write_text(
        json.dumps({"detectors": [{"name": "id", "kind": "pii", "pattern": r"\bINT-\d{6}\b"}]}),
        "utf-8",
    )
    registry = DetectorRegistry()
    registry.load_patterns_file(patterns)

    case = run_suite(
        suite=read_suite_dir(tmp_path), predictions_path=preds, registry=registry
    ).cases[0]

    assert case["failures"] == ["pii_detected", "secret_detected"]
    assert (case["pii"]["id"], case["secrets"]["aws_access_key"]) == (1, 1)


def test_custom_detector_sees_plain_text_unchanged(tmp_path: Path) -> None:
    r"""``CORP\nancy`` in a plain string is a login, not a line break."""
    registry = DetectorRegistry()
    seen: list[str] = []
    registry.register(DetectorPlugin("login", "pii", lambda t: seen.append(t) or {}))
    (tmp_path / "suite.json").write_text('{"checks": {"pii": {"enabled": true}}}', "utf-8")
    (tmp_path / "cases.jsonl").write_text('{"id": "c"}\n', "utf-8")
    preds = tmp_path / "preds.jsonl"
    preds.write_text(json.dumps({"id": "c", "prediction": "Sign in as CORP\\nancy"}), "utf-8")

    run_suite(suite=read_suite_dir(tmp_path), predictions_path=preds, registry=registry)

    assert seen == ["Sign in as CORP\\nancy"]
