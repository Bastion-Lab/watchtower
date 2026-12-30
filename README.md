# Watchtower

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-lightgrey)

Zero dependency Python CLI for auditing repositories and workspaces for Shadow AI usage, unsafe model checkpoints, misconfigured MCP servers, and hardcoded AI credentials.

## Installation

Install directly from GitHub:

```bash
pip install git+https://github.com/Bastion-Lab/watchtower.git
```

Or isolate it with `pipx`:

```bash
pipx install git+https://github.com/Bastion-Lab/watchtower.git
```

For local development:

```bash
git clone https://github.com/Bastion-Lab/watchtower.git
cd watchtower
pip install -e ".[dev]"
```

Requires Python 3.10 or newer. Runtime uses only the Python standard library.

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

| Category | Targets | Severity |
| --- | --- | --- |
| `mcp_server` | `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, `claude_desktop_config.json` (shell exec, `npx -y`, plaintext env keys) | `MEDIUM` / `HIGH` / `CRITICAL` |
| `model_weight` | `.pt`, `.pth`, `.pkl`, `.h5`, `.keras`, `.onnx`, `.bin`, `.safetensors`, `.gguf` | `LOW` / `MEDIUM` / `HIGH` |
| `llm_sdk` | OpenAI, Anthropic, Google GenAI, Transformers, LangChain, LangGraph, CrewAI, LiteLLM, FastMCP, vLLM, Ollama | `LOW` |
| `exposed_secret` | AI provider API keys, AWS access key IDs, GitHub tokens, Hugging Face tokens | `CRITICAL` |
| `high_risk_drift` | Automated credit scoring, hiring screening, biometric or clinical triage patterns | `HIGH` |
| `prohibited_practice` | Prohibited AI capability indicators requiring legal review | `CRITICAL` |

## CLI Options and Exit Codes

```text
watchtower scan [path] [--format table|json|sarif] [--output FILE] [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--max-files N]
watchtower --version
```

| Exit Code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings meeting `--fail-on` |
| `1` | Invalid path or runtime error |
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
      - run: pip install git+https://github.com/Bastion-Lab/watchtower.git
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

## Testing

```bash
pytest -q
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
