import httpx
import time

from shared.ai.llm_adapter import LLMAdapter


def rca_response():
    return {
        "incident_summary": "Assessment based on the supplied evidence.",
        "severity": "LOW",
        "suspected_root_causes": [],
        "supporting_event_ids": [],
        "affected_functions": [],
        "alternative_explanations": [],
        "recommended_remediations": [],
        "uncertainty_and_limitations": "Limited to the supplied evidence.",
    }


def adapter(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("LLM_FALLBACK_PROVIDER", "groq")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    monkeypatch.delenv("GROQ_API", raising=False)
    monkeypatch.setattr("shared.ai.llm_adapter.time.sleep", lambda *_: None)
    return LLMAdapter()


def http_error(status, headers=None):
    request = httpx.Request("POST", "https://provider.invalid")
    response = httpx.Response(status, headers=headers, json={"error": "provider failure"}, request=request)
    return httpx.HTTPStatusError("provider failure", request=request, response=response)


def test_gemini_success_does_not_call_groq(monkeypatch):
    llm = adapter(monkeypatch)
    calls = []
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: calls.append("gemini") or rca_response())
    monkeypatch.setattr(llm, "_call_groq", lambda *_: calls.append("groq") or rca_response())

    result = llm.analyze_network("net-success", [], {"sample_count": 0})

    assert result.analysis_mode == "gemini"
    assert result.model_name == "gemini-3.8-flash"
    assert calls == ["gemini"]


def test_gemini_429_fails_over_to_groq_and_honors_retry_after(monkeypatch):
    llm = adapter(monkeypatch)
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: (_ for _ in ()).throw(http_error(429, {"Retry-After": "45"})))
    monkeypatch.setattr(llm, "_call_groq", lambda *_: rca_response())

    result = llm.analyze_network("net-quota", [], {"sample_count": 0})

    assert result.analysis_mode == "groq"
    assert result.model_name == "qwen/qwen3.8-27b"
    assert llm._provider_cooldown_until["gemini"] >= time.monotonic() + 44


def test_missing_gemini_key_uses_configured_groq(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("LLM_FALLBACK_PROVIDER", "groq")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    llm = LLMAdapter()
    monkeypatch.setattr(llm, "_call_groq", lambda *_: rca_response())

    result = llm.analyze_network("net-no-primary-key", [], {"sample_count": 0})

    assert result.analysis_mode == "groq"
    assert result.model_name == "qwen/qwen3.8-27b"


def test_provider_timeout_fails_over_for_calltrace(monkeypatch):
    llm = adapter(monkeypatch)
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: (_ for _ in ()).throw(httpx.ReadTimeout("timeout")))
    monkeypatch.setattr(llm, "_call_groq", lambda *_: rca_response())

    result = llm.analyze("trace-timeout", [])

    assert result.analysis_mode == "groq"
    assert result.model_name == "qwen/qwen3.8-27b"


def test_invalid_gemini_response_fails_over_to_groq(monkeypatch):
    llm = adapter(monkeypatch)
    calls = []
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: calls.append("gemini") or {"incident_summary": "incomplete"})
    monkeypatch.setattr(llm, "_call_groq", lambda *_: calls.append("groq") or rca_response())

    result = llm.analyze_network("net-invalid", [], {"sample_count": 0})

    assert result.analysis_mode == "groq"
    assert calls == ["gemini", "groq"]


def test_both_providers_failed_uses_deterministic_fallback(monkeypatch):
    llm = adapter(monkeypatch)
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: (_ for _ in ()).throw(http_error(503)))
    monkeypatch.setattr(llm, "_call_groq", lambda *_: (_ for _ in ()).throw(http_error(401)))

    result = llm.analyze_network("net-offline", [], {"sample_count": 0})

    assert result.analysis_mode == "rule_based_offline"
    assert result.model_name == "deterministic_network_engine_v1"


def test_cooldown_skips_gemini_on_following_operation(monkeypatch):
    llm = adapter(monkeypatch)
    gemini_calls = []
    groq_calls = []
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: gemini_calls.append(1) or (_ for _ in ()).throw(http_error(429)))

    def groq(*_):
        groq_calls.append(1)
        if len(groq_calls) == 1:
            raise http_error(503)
        return rca_response()

    monkeypatch.setattr(llm, "_call_groq", groq)
    assert llm.analyze_network("net-cooldown-1", [], {"sample_count": 0}).analysis_mode == "rule_based_offline"
    llm._provider_cooldown_until["groq"] = 0
    assert llm.analyze_network("net-cooldown-2", [], {"sample_count": 0}).analysis_mode == "groq"
    assert gemini_calls == [1]
    assert len(groq_calls) == 2


def test_secureops_fails_over_and_keeps_exact_evidence_refs(monkeypatch):
    llm = adapter(monkeypatch)
    finding = {"scanner_name": "semgrep", "rule_id": "c.rule", "file_path": "src/app.c", "line_number": 4,
               "severity": "HIGH", "title": "Unsafe copy", "description": "Unbounded copy"}
    evidence = {"scanner": "semgrep", "rule_id": "c.rule", "file": "src/app.c", "line": 4}
    captured = []
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: (_ for _ in ()).throw(http_error(429)))

    def groq(_system, payload):
        captured.append(payload)
        return {
            "likely_cause": "Missing destination bound.", "impact": "Input may overwrite memory.",
            "recommendation": "Bound and validate the copy.", "evidence_refs": [evidence],
        }

    monkeypatch.setattr(llm, "_call_groq", groq)

    result = llm.investigate_security_finding(finding, "API_KEY=synthetic-value-123456; strcpy(dst, src)")

    assert result["mode"] == "groq"
    assert result["model"] == "qwen/qwen3.8-27b"
    assert result["evidence_refs"] == [evidence]
    assert "synthetic-value-123456" not in captured[0]


def test_invalid_groq_output_uses_deterministic_fallback(monkeypatch):
    llm = adapter(monkeypatch)
    monkeypatch.setattr(llm, "_call_gemini", lambda *_: {"incident_summary": "incomplete"})
    monkeypatch.setattr(llm, "_call_groq", lambda *_: {"incident_summary": "also incomplete"})

    result = llm.analyze_network("net-invalid-both", [], {"sample_count": 0})

    assert result.analysis_mode == "rule_based_offline"


def test_groq_configuration_accepts_legacy_secret_name(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GROQ_API", "legacy-test-key")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_MODEL", "qwen/qwen3.8-27b")

    llm = LLMAdapter()

    assert llm.groq_key == "legacy-test-key"
    assert llm.groq_model == "qwen/qwen3.8-27b"


def test_groq_transport_uses_configured_model_and_authorization(monkeypatch):
    import shared.ai.llm_adapter as adapter_module

    llm = adapter(monkeypatch)
    observed = []

    class FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, headers, json):
            observed.append((url, headers, json))
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"incident_summary":"ok"}'}}]},
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr(adapter_module.httpx, "Client", FakeClient)
    assert llm._call_groq("system", "bounded evidence") == {"incident_summary": "ok"}
    url, headers, body = observed[0]
    assert url == "https://api.groq.com/openai/v1/chat/completions"
    assert headers["Authorization"] == "Bearer test-groq-key"
    assert "test-groq-key" not in url
    assert body["model"] == "qwen/qwen3.8-27b"
    assert body["max_completion_tokens"] == 1200
    assert body["response_format"] == {"type": "json_object"}


def test_groq_rate_limit_reset_header_is_parsed(monkeypatch):
    llm = adapter(monkeypatch)
    error = http_error(429, {"x-ratelimit-reset-requests": "2m15.5s"})
    assert llm._retry_after_seconds(error) == 135

