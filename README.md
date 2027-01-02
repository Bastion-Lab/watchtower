# Watchtower

[![CI](https://github.com/Bastion-Lab/watchtower/actions/workflows/ci.yml/badge.svg)](https://github.com/Bastion-Lab/watchtower/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/watchtower-ai)](https://pypi.org/project/watchtower-ai/)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-lightgrey)

Zero-dependency Python CLI by [BastionLab](https://bastionlabsecurity.com) for auditing repositories and workspaces for Shadow AI SDKs, misconfigured MCP servers, unsafe model checkpoints (zero-execution static inspection for Pickle, Keras, ONNX, and SafeTensors), and hardcoded AI credentials.

## Installation

Install from PyPI:

```bash
pip install watchtower-ai
```

Or isolate it with `pipx`:

```bash
pipx install watchtower-ai
```

For local development:

```bash
git clone https://github.com/Bastion-Lab/watchtower.git
cd watchtower
pip install -e ".[dev]"
```

Requires Python 3.10 or newer. Runtime uses only the Python standard library — zero external dependencies, zero GPU, zero network calls.

## Quickstart

```bash
watchtower scan .
```

Example output:

```text
Watchtower AI Inventory Scan: .
Grade: B | Posture: 72.0/100 | Risk: 28.0/100
Watchtower inspected 18 files in 4.2ms: found 1 MCP servers, 2 model weights (1 unverified/legacy), 2 AI SDK bindings, and 0 exposed secrets.

ID           SEVERITY  CATEGORY             LOCATION                           NAME
--------------------------------------------------------------------------------------
WT-MCP-001   HIGH      mcp_server           .cursor/mcp.json                   MCP Server: shell-tool
WT-MOD-002   HIGH      model_weight         models/classifier.pt               classifier.pt
WT-MOD-003   LOW       model_weight         models/embeddings.safetensors      embeddings.safetensors
WT-SDK-004   LOW       llm_sdk              app/client.py:3                    OpenAI SDK
WT-SDK-005   LOW       llm_sdk              app/agent.py:1                     Anthropic SDK
```

## What It Scans

| Category | Targets & Static Checks | Severity |
| --- | --- | --- |
| `mcp_server` | `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json`, `.mcp.json`, `mcp.json`, `mcp_config.json`, `mcp_servers.json`, `claude_desktop_config.json` (shell exec, `npx -y`, plaintext env keys) | `MEDIUM` / `HIGH` / `CRITICAL` |
| `model_weight` | Zero-execution audit + SHA-256 digest (<=64 MB): Pickle/PyTorch opcodes (`.pt`, `.pth`, `.pkl`, `.bin`), Keras Lambda layers (`.keras`, `.h5`), ONNX `external_data` path traversal (`.onnx`), SafeTensors header verification (`.safetensors`), GGUF inventory (`.gguf`) | `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` |
| `llm_sdk` | OpenAI, Anthropic, Google GenAI, Transformers, LangChain, LangGraph, CrewAI, LiteLLM, MCP SDK, FastMCP, vLLM, Ollama | `LOW` |
| `exposed_secret` | Anthropic, OpenAI, Google AI / Gemini, AWS access key IDs, GitHub tokens, Hugging Face tokens (in source and `.env` files, excluding `.env.example`/`.sample`/`.template`/`.dist`) | `CRITICAL` |
| `high_risk_drift` | Automated credit scoring, hiring screening, biometric or clinical triage patterns | `HIGH` |
| `prohibited_practice` | Prohibited AI capability indicators requiring legal review | `CRITICAL` |

Model files are **never loaded or executed** (`pickle.load` and `torch.load` are never called).

## CLI Options and Exit Codes

```text
watchtower scan [path] [--format table|json|sarif] [--output FILE] [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--max-files N]
watchtower --version
```

| Exit Code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings meeting `--fail-on` |
| `1` | Invalid path, invalid options, or output write error |
| `2` | One or more findings met or exceeded `--fail-on` |

## CI Integration (GitHub Actions and SARIF)

```yaml
name: watchtower
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install watchtower-ai
      - run: watchtower scan . --format sarif --output watchtower.sarif --fail-on HIGH
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: watchtower.sarif
```

## Python API

```python
from watchtower import WatchtowerScanner

report = WatchtowerScanner().scan("./repo")
print(report.safety_rating, report.counts)
sarif = report.to_sarif()
```

## BastionLab Open-Source Stack

| Project | Role | License |
| --- | --- | --- |
| **Watchtower** ([PyPI](https://pypi.org/project/watchtower-ai/)) | `pip install watchtower-ai` — Zero-dependency static scanner for Shadow AI, MCP configs & model checkpoints | Apache-2.0 |
| **[`bastionlab-guard`](https://github.com/Bastion-Lab/bastionlab-guard)** (`pip install bastionlab-guard`) | Local CPU-first runtime guardrails for prompts, RAG docs & MCP/shell tool calls | Apache-2.0 |
| **[Open Security Models](https://huggingface.co/BastionLab)** | `Bastion-Sentinel`, `Bastion-Decision`, `Bastion-Router` & `Bastion-Shell-Guard` on Hugging Face ([Demo Space](https://huggingface.co/spaces/BastionLab/bastion-sentinel-demo)) | Apache-2.0 |
| **[Documentation](https://bastionlabsecurity.com/docs)** | SDK reference, CLI guide, MCP policy & CPU benchmarks | — |

## Testing

```bash
pytest -q
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
