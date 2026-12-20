"""The model a tier-2 judgement is asked with, and how a retired one fails.

A run naming no model is judged by its provider's default. The stored verdict
is keyed on that model, so a change of default re-opens the verdicts the
earlier default gave, exactly as naming a different model does. A model its
provider has retired fails with an error that says so.
"""

from __future__ import annotations

import pytest

from mipiti_verify import tier2
from mipiti_verify.runner import _tier2_evidence_hash
from mipiti_verify.tier2 import (
    DEFAULT_MODELS,
    OpenAIProvider,
    RetiredModelError,
    _openai_retirement,
    resolved_model,
)


def test_a_run_naming_no_model_is_asked_with_the_provider_default():
    assert resolved_model("openai", None) == DEFAULT_MODELS["openai"]
    assert resolved_model("OpenAI", "") == DEFAULT_MODELS["openai"]
    assert resolved_model("anthropic", None) == DEFAULT_MODELS["anthropic"]
    assert resolved_model("openai", "gpt-5.2") == "gpt-5.2"


def test_no_default_is_a_retired_model():
    for provider, model in DEFAULT_MODELS.items():
        assert not _openai_retirement(model), f"{provider} defaults to a retired model"


@pytest.mark.parametrize("model, retired", [
    ("gpt-4o", True),
    ("gpt-4o-mini", True),
    ("GPT-4.1", True),
    ("gpt-4.1-mini", True),
    ("gpt-4o-2024-08-06", True),
    ("gpt-4o-mini-tts", False),
    ("gpt-4.1-nano", False),
    ("gpt-6-luna", False),
])
def test_the_retired_models_are_named_and_nothing_else(model, retired):
    assert bool(_openai_retirement(model)) is retired


def _provider(model, error):
    class _Completions:
        def create(_self, **kwargs):
            raise error

    prov = OpenAIProvider.__new__(OpenAIProvider)
    prov.model = model
    prov.client = type("Cl", (), {"chat": type("Chat", (), {"completions": _Completions()})})()
    return prov


def _evaluate(prov):
    return prov.evaluate(assertion_type="function_exists",
                         assertion_params={"name": "foo", "file": "x.py"},
                         source_code="def foo(): pass")


@pytest.mark.parametrize("today", ["2027-01-14", "2027-03-01"])
def test_a_retired_model_fails_naming_its_retirement(monkeypatch, today):
    monkeypatch.setattr(tier2, "_today", lambda: today)
    prov = _provider("gpt-4o-mini", RuntimeError("The model `gpt-4o-mini` does not exist"))
    with pytest.raises(RetiredModelError, match="retired by OpenAI on 2027-01-14") as info:
        _evaluate(prov)
    assert "does not exist" in str(info.value), "the provider's own message is kept"


def test_before_its_retirement_a_failure_is_the_providers_own(monkeypatch):
    """Before the date the model still answers: a rate limit or a network
    failure on it is raised as it came, never as a retirement."""
    monkeypatch.setattr(tier2, "_today", lambda: "2027-01-13")
    prov = _provider("gpt-4o-mini", RuntimeError("rate limited"))
    with pytest.raises(RuntimeError, match="rate limited") as info:
        _evaluate(prov)
    assert not isinstance(info.value, RetiredModelError)


def test_today_is_an_iso_date():
    import re as _re

    assert _re.fullmatch(r"\d{4}-\d{2}-\d{2}", tier2._today())


def test_a_current_model_failing_raises_the_providers_error():
    prov = _provider("gpt-6-luna", RuntimeError("rate limited"))
    with pytest.raises(RuntimeError, match="rate limited") as info:
        _evaluate(prov)
    assert not isinstance(info.value, RetiredModelError)


def _key(model):
    return _tier2_evidence_hash("function_exists", {"name": "foo", "file": "x.py"},
                                "def foo(): pass", "repository_file", "openai", model)


class _Pass:
    def evaluate(self, **kwargs):
        return True, "shown"


_ASSERTION = {"id": "asrt_x", "type": "function_exists",
              "params": {"file": "svc.py", "name": "_guard"}, "repo": "acme/widgets"}


def _verify(tmp_path, monkeypatch, model, cached=None):
    from unittest.mock import MagicMock

    from mipiti_verify.runner import Runner

    (tmp_path / "svc.py").write_text(
        "import os\n\n\ndef _guard():\n    return check()\n", encoding="utf-8")
    runner = Runner(client=MagicMock(), project_root=str(tmp_path),
                    tier2_provider="openai", tier2_model=model, repo="acme/widgets",
                    tier2_consistency_n=1)
    asked = []

    def fake_get_provider(name, model=None, **kw):
        asked.append(resolved_model(name, model))
        return _Pass()

    monkeypatch.setattr(tier2, "get_provider", fake_get_provider)
    assertion = dict(_ASSERTION)
    if cached:
        assertion["tier2_cached"] = cached
    return runner._verify_tier2(assertion), asked


@pytest.mark.parametrize("named", [None, DEFAULT_MODELS["openai"]])
def test_the_runner_keys_and_names_the_verdict_by_the_model_asked(tmp_path, monkeypatch, named):
    """A run naming no model and one naming the default are judged by the same
    model: one key, one reviewer, both the model's name."""
    result, asked = _verify(tmp_path, monkeypatch, named)
    assert asked == [DEFAULT_MODELS["openai"]]
    assert result["status"] == "pass"
    assert result["reviewer"] == f"ai:openai/{DEFAULT_MODELS['openai']}"
    unnamed, _ = _verify(tmp_path, monkeypatch, None)
    assert result["tier2_evidence_hash"] == unnamed["tier2_evidence_hash"]


def test_a_verdict_the_earlier_default_gave_is_judged_again(tmp_path, monkeypatch):
    """Earlier releases stored a default's verdict under an empty model name.
    A run naming no model now keys on the default's name, so that verdict is
    not reused: its judge changed. The verdict under the current key is."""
    from mipiti_verify import runner as runner_module

    calls = []
    real = runner_module._tier2_evidence_hash

    def recording(*args, **kwargs):
        calls.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(runner_module, "_tier2_evidence_hash", recording)
    first, _ = _verify(tmp_path, monkeypatch, None)
    current = first["tier2_evidence_hash"]
    (args, kwargs), = calls
    assert args[5] == DEFAULT_MODELS["openai"]
    # The same inputs, keyed as the earlier releases keyed a default's verdict.
    earlier = real(*args[:5], "", **kwargs)
    assert earlier != current
    stored = {"status": "pass", "reasoning": "", "consistency_n": 1}

    reused, asked = _verify(tmp_path, monkeypatch, None,
                            cached=dict(stored, evidence_hash=current))
    assert reused["reviewer"] == "cache" and asked == []
    rejudged, asked = _verify(tmp_path, monkeypatch, None,
                              cached=dict(stored, evidence_hash=earlier))
    assert rejudged["reviewer"] != "cache" and asked == [DEFAULT_MODELS["openai"]]


def test_a_change_of_default_reopens_what_the_earlier_default_judged():
    """The key a default's verdict is stored under is the default's own name,
    so the earlier default's verdict does not match the new one."""
    assert _key(resolved_model("openai", None)) == _key(DEFAULT_MODELS["openai"])
    assert _key(DEFAULT_MODELS["openai"]) != _key("gpt-4o")
    assert _key(DEFAULT_MODELS["openai"]) != _key("")
