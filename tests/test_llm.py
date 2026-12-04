from llm.client import configured_models, normalize_summary, parse_json_object


def test_env_models_override_config(monkeypatch):
    monkeypatch.setenv("OPENROUTER_MODELS", " first:free, second:free , ")
    assert configured_models({"models": ["config:free"]}) == ["first:free", "second:free"]


def test_models_fall_back_to_config(monkeypatch):
    monkeypatch.delenv("OPENROUTER_MODELS", raising=False)
    assert configured_models({"models": ["config:free", " ", ""]}) == ["config:free"]


def test_parse_code_fenced_json():
    assert parse_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_object("not json") is None


def test_summary_validation():
    summary = normalize_summary(
        {
            "headline": "Headline",
            "what_happened": "Text",
            "who_is_affected": "not stated",
            "recommended_action": "Patch",
            "severity": "HIGH",
            "category": "advisory",
            "cves": ["cve-2026-1234", "bad"],
        }
    )
    assert summary["severity"] == "high"
    assert summary["cves"] == ["CVE-2026-1234"]
    assert normalize_summary({"headline": "x"}) is None
    assert normalize_summary(
        {
            "headline": "x",
            "what_happened": "x",
            "who_is_affected": "x",
            "recommended_action": "x",
            "severity": "urgent",
            "category": "other",
        }
    ) is None
