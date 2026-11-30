"""Model provider selection for `draft assess`. Builds the Strands model objects; no network calls."""

import pytest

from draft.agent import build_model
from draft.config import OPENROUTER_BASE_URL, ModelConfig


def test_anthropic_default():
    m = build_model(ModelConfig(api_key="sk-test"))
    assert m.get_config()["model_id"] == "claude-opus-5-5"


def test_openai_uses_max_completion_tokens():
    m = build_model(ModelConfig(provider="openai", model_id="gpt-5", api_key="sk-test"))
    assert m.get_config()["params"] == {"max_completion_tokens": 16000}


def test_openai_compatible_endpoint_uses_max_tokens():
    m = build_model(ModelConfig(provider="openai", model_id="qwen3", base_url="http://localhost:8000/v1",
                                api_key="x"))
    assert m.client_args["base_url"] == "http://localhost:8000/v1"
    assert m.get_config()["params"] == {"max_tokens": 16000}


def test_openrouter_defaults(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test")
    m = build_model(ModelConfig(provider="openrouter", model_id="anthropic/claude-opus-5-5"))
    assert m.client_args == {"base_url": OPENROUTER_BASE_URL, "api_key": "or-test"}
    assert m.get_config()["model_id"] == "anthropic/claude-opus-5-5"


def test_openrouter_without_key_fails_clearly(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        build_model(ModelConfig(provider="openrouter", model_id="openai/gpt-5"))


def test_bedrock_region():
    m = build_model(ModelConfig(provider="bedrock", model_id="anthropic.claude-opus-5-5", region="us-west-2"))
    assert m.client.meta.region_name == "us-west-2"


def test_override_switching_provider_drops_provider_params():
    cfg = ModelConfig(params={"output_config": {"effort": "high"}}, base_url="https://x", max_tokens=8000)
    new = cfg.override("openai:gpt-5")
    assert (new.provider, new.model_id, new.params, new.base_url, new.max_tokens) == ("openai", "gpt-5", {}, None, 8000)


def test_override_same_provider_keeps_params():
    cfg = ModelConfig(params={"output_config": {"effort": "high"}})
    assert cfg.override("anthropic:claude-sonnet-5-5").params == {"output_config": {"effort": "high"}}


def test_override_model_id_may_contain_colons():
    assert ModelConfig().override("openrouter:meta-llama/llama-4:free").model_id == "meta-llama/llama-4:free"


@pytest.mark.parametrize("spec", ["gemini:pro", "openai", "openai:"])
def test_override_rejects_bad_specs(spec):
    with pytest.raises(ValueError):
        ModelConfig().override(spec)
