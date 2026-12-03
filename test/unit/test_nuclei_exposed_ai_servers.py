import unittest
from typing import Any, Dict, List

from artemis.binds import TaskType
from artemis.config import Config
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.modules.nuclei.reporter import NucleiReporter
from artemis.reporting.severity import Severity, get_severity

# Descriptions are copied from the templates, as the Polish translations are matched by description.
OLLAMA_DESCRIPTION = "Detected an exposed Ollama API without proper authorization, allowing unauthorized access to AI models and operations.\n"
OLLAMA_DIFFERENT_PORT_DESCRIPTION = "An Ollama server is available on port 11434 without authentication. Anyone can use its models at the owner's expense, as well as pull and delete models.\n"
VLLM_DESCRIPTION = "Detects a vLLM inference server exposing its OpenAI-compatible API without authentication. The /v1/models endpoint returns the list of served models and is reachable by any unauthenticated client, allowing model enumeration and unauthorized inference (resource abuse / cost and information exposure). vLLM does not enable an API key by default; it is only enforced when the server is started with --api-key.\n"
LITELLM_DESCRIPTION = "LiteLLM proxy was detected with anonymous access to the model listing API. LiteLLM proxies that ship without `general_settings.master_key` (or with the key disabled) expose the configured upstream model catalog via /v1/models and /model/info — revealing which OpenAI / Anthropic / Azure / Bedrock / local-LLM endpoints are wired in, often along with their litellm_params routing config, and frequently leaving /chat/completions and /embeddings reachable without any bearer token.\n"
MCP_DESCRIPTION = "Detects a Model Context Protocol server exposing the Streamable HTTP transport that completes the JSON-RPC 2.0 `initialize` handshake without any credentials. The MCP lifecycle requires `initialize` to be the first interaction on a connection, and a spec-compliant server answers it with an InitializeResult carrying `protocolVersion`, `capabilities` and `serverInfo`. Receiving that result from an unauthenticated POST shows the endpoint performs no authorization before entering the operation phase, so any caller can go on to enumerate and invoke the tools, resources and prompts the server exposes.\n"


def _finding(
    template: str | None, template_id: str, severity: str, description: str, matched_at: str
) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "template-id": template_id,
        "info": {"severity": severity, "description": description},
        "matched-at": matched_at,
    }
    # Custom templates don't have the "template" key and are reported as custom:template-id
    if template:
        finding["template"] = template
    return finding


def _reports(findings: List[Dict[str, Any]], language: Language) -> List[Report]:
    return NucleiReporter.create_reports(
        {
            "headers": {"receiver": "nuclei", "type": TaskType.NUCLEI_TARGET},
            "created_at": None,
            # An IP is used instead of a domain so that no DNS lookups are performed.
            "payload": {"host": "127.0.0.1", "port": 80},
            "payload_persistent": {"original_ip": "127.0.0.1"},
            "result": findings,
        },
        language,
    )


class NucleiExposedAIServersTest(unittest.TestCase):
    def test_templates_are_run_regardless_of_severity_threshold(self) -> None:
        for template in [
            "http/misconfiguration/ollama-improper-authorization.yaml",
            "http/exposures/apis/vllm-openai-api-exposed.yaml",
            "http/misconfiguration/litellm-unauth-model-exposure.yaml",
            "http/exposures/apis/mcp-streamable-http-exposure.yaml",
        ]:
            with self.subTest(template=template):
                self.assertIn(template, Config.Modules.Nuclei.NUCLEI_ADDITIONAL_TEMPLATES)

    def test_reports(self) -> None:
        cases = [
            (
                _finding(
                    "http/misconfiguration/ollama-improper-authorization.yaml",
                    "ollama-improper-authorization",
                    "medium",
                    OLLAMA_DESCRIPTION,
                    "http://127.0.0.1:11434/api/tags",
                ),
                "group:ollama-without-authentication",
                Severity.HIGH,
                "Wykryto serwer Ollama dostępny bez uwierzytelniania.",
            ),
            (
                _finding(
                    None,
                    "unauth-ollama-different-port",
                    "high",
                    OLLAMA_DIFFERENT_PORT_DESCRIPTION,
                    "http://127.0.0.1:11434/api/tags",
                ),
                "group:ollama-without-authentication",
                Severity.HIGH,
                "Wykryto serwer Ollama dostępny bez uwierzytelniania.",
            ),
            (
                _finding(
                    "http/exposures/apis/vllm-openai-api-exposed.yaml",
                    "vllm-openai-api-exposed",
                    "medium",
                    VLLM_DESCRIPTION,
                    "http://127.0.0.1:8000/v1/models",
                ),
                "http/exposures/apis/vllm-openai-api-exposed.yaml",
                Severity.MEDIUM,
                "Wykryto serwer vLLM dostępny bez uwierzytelniania.",
            ),
            (
                _finding(
                    "http/misconfiguration/litellm-unauth-model-exposure.yaml",
                    "litellm-unauth-model-exposure",
                    "medium",
                    LITELLM_DESCRIPTION,
                    "http://127.0.0.1:4000/model/info",
                ),
                "http/misconfiguration/litellm-unauth-model-exposure.yaml",
                Severity.MEDIUM,
                "Wykryto serwer proxy LiteLLM dostępny bez uwierzytelniania.",
            ),
            (
                _finding(
                    "http/exposures/apis/mcp-streamable-http-exposure.yaml",
                    "mcp-streamable-http-exposure",
                    "unknown",
                    MCP_DESCRIPTION,
                    "http://127.0.0.1:80/mcp",
                ),
                "http/exposures/apis/mcp-streamable-http-exposure.yaml",
                Severity.HIGH,
                "Wykryto serwer MCP (Model Context Protocol) dostępny bez uwierzytelniania.",
            ),
        ]

        for finding, expected_template_name, expected_severity, expected_translation_start in cases:
            with self.subTest(template_id=finding["template-id"]):
                (report,) = _reports([finding], Language.pl_PL)  # type: ignore
                self.assertEqual(report.report_type, NucleiReporter.NUCLEI_VULNERABILITY)
                self.assertEqual(report.additional_data["template_name"], expected_template_name)
                self.assertEqual(get_severity(report), expected_severity)
                self.assertTrue(
                    report.additional_data["description_translated"].startswith(expected_translation_start),
                    report.additional_data["description_translated"],
                )

    def test_ollama_found_by_both_templates_is_reported_once(self) -> None:
        reports = _reports(
            [
                _finding(
                    "http/misconfiguration/ollama-improper-authorization.yaml",
                    "ollama-improper-authorization",
                    "medium",
                    OLLAMA_DESCRIPTION,
                    "http://127.0.0.1:11434/api/tags",
                ),
                _finding(
                    None,
                    "unauth-ollama-different-port",
                    "high",
                    OLLAMA_DIFFERENT_PORT_DESCRIPTION,
                    "http://127.0.0.1:11434/api/tags",
                ),
            ],
            Language.pl_PL,  # type: ignore
        )
        self.assertEqual(len(reports), 1)
