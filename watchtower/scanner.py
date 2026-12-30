"""
Watchtower: Shadow AI, Model Checkpoint & MCP Server Inventory Scanner.

Zero-dependency pure-stdlib scanner that walks local repositories or workspaces
to surface:
- MCP server configs (.cursor/mcp.json, claude_desktop_config.json, mcp.json, .vscode/mcp.json)
- Model checkpoints (.pt, .pth, .pkl, .h5, .keras, .onnx, .bin, .safetensors, .gguf)
- Unmediated LLM/Agent SDK imports (OpenAI, Anthropic, Google GenAI, LangChain, CrewAI, LiteLLM, etc.)
- Hardcoded AI provider and cloud credentials
- Risk-tier drift indicators (high-risk and prohibited AI capability patterns)
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    ".next",
    "out",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".wrangler",
}

MODEL_EXTENSIONS: Dict[str, Tuple[str, str, str]] = {
    ".pt": (
        "HIGH",
        "PyTorch pickle-backed checkpoint (arbitrary code execution risk)",
        "Inspect opcodes before loading and migrate weights to SafeTensors.",
    ),
    ".pth": (
        "HIGH",
        "PyTorch pickle-backed checkpoint (arbitrary code execution risk)",
        "Inspect opcodes before loading and migrate weights to SafeTensors.",
    ),
    ".pkl": (
        "HIGH",
        "Raw Python pickle artifact (arbitrary code execution risk)",
        "Replace pickle serialization with SafeTensors or JSON.",
    ),
    ".h5": (
        "HIGH",
        "HDF5 Keras archive (potential unsafe Lambda bytecode layers)",
        "Audit serialized layers and convert weights to SafeTensors.",
    ),
    ".keras": (
        "HIGH",
        "Keras archive (potential custom lambda/config objects)",
        "Audit serialized layers before loading in production.",
    ),
    ".onnx": (
        "MEDIUM",
        "ONNX graph artifact (verify external data path traversal)",
        "Run external-data path verification before serving.",
    ),
    ".bin": (
        "MEDIUM",
        "Binary weight shard (may use legacy pickle weights_only=False)",
        "Verify format and record its SHA-256 digest in your AI bill of materials.",
    ),
    ".safetensors": (
        "LOW",
        "Zero-execution SafeTensors checkpoint format verified",
        "Pin SHA-256 weight digest in your provenance manifest.",
    ),
    ".gguf": (
        "LOW",
        "Quantized GGUF model weight file",
        "Pin SHA-256 digest in your provenance manifest prior to deployment.",
    ),
}

MCP_FILENAMES = {
    "mcp.json",
    "mcp_servers.json",
    "claude_desktop_config.json",
}

CODE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx", ".yaml", ".yml", ".toml"}
MAX_TEXT_BYTES = 512 * 1024

SDK_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("OpenAI SDK", re.compile(r"(?:\bfrom\s+openai\b|\bimport\s+openai\b|['\"]openai['\"])")),
    ("Anthropic SDK", re.compile(r"(?:\bfrom\s+anthropic\b|\bimport\s+anthropic\b|['\"]@?anthropic-ai/sdk['\"]|['\"]anthropic['\"])")),
    ("Google GenAI SDK", re.compile(r"(?:\bgoogle\.genai\b|\bgoogle\.generativeai\b|['\"]@google/genai['\"])")),
    ("HuggingFace Transformers", re.compile(r"(?:\bfrom\s+transformers\b|\bimport\s+transformers\b)")),
    ("LangChain / LangGraph", re.compile(r"(?:\bfrom\s+langchain\b|\bimport\s+langchain\b|\bfrom\s+langgraph\b|\bimport\s+langgraph\b)")),
    ("CrewAI Agent Framework", re.compile(r"(?:\bfrom\s+crewai\b|\bimport\s+crewai\b)")),
    ("LiteLLM Router", re.compile(r"(?:\bfrom\s+litellm\b|\bimport\s+litellm\b)")),
    ("FastMCP Server/Client", re.compile(r"(?:\bfrom\s+fastmcp\b|\bmcp\.server\b|\bModelContextProtocol\b)")),
    ("vLLM / Ollama Runtime", re.compile(r"(?:\bfrom\s+vllm\b|\bimport\s+ollama\b|http://(?:localhost|127\.0\.0\.1):11434)")),
]

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("OpenAI / Live API Key", re.compile(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{18,}\b")),
]

HIGH_RISK_DRIFT_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "High-Risk Scope Indicator: Credit / Loan Scoring",
        re.compile(r"\b(?:credit_scor\w*|loan_approv\w*|creditworthiness|bnpl_limit\w*)\b", re.IGNORECASE),
        "Automated creditworthiness / essential private services screening (high-risk tier)",
    ),
    (
        "High-Risk Scope Indicator: HR / Recruitment Screening",
        re.compile(r"\b(?:candidate_rank\w*|resume_screen\w*|cv_filter\w*|applicant_scor\w*)\b", re.IGNORECASE),
        "Automated employment & applicant ranking workflow (high-risk tier)",
    ),
    (
        "High-Risk Scope Indicator: Biometric / Clinical Triage",
        re.compile(r"\b(?:biometric_identif\w*|medical_triage\w*|patient_diagnos\w*)\b", re.IGNORECASE),
        "Biometrics or clinical triage workflow (high-risk tier)",
    ),
]

PROHIBITED_PRACTICE_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "Prohibited Practice Indicator",
        re.compile(r"\b(?:social_scor\w*|workplace_emotion\w*|untargeted_face_scrap\w*|subliminal_manipulat\w*|nudifier\w*)\b", re.IGNORECASE),
        "Flagged prohibited AI practice pattern requiring legal review",
    ),
]

SEVERITY_TO_SARIF_LEVEL: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


@dataclass
class WatchtowerAsset:
    id: str
    category: str  # mcp_server | model_weight | llm_sdk | exposed_secret | high_risk_drift | prohibited_practice
    name: str
    file_path: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    risk_reason: str
    remediation: str
    line: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WatchtowerReport:
    target_path: str
    scanned_files: int
    risk_score: float
    posture_score: float
    safety_rating: str
    summary: str
    counts: Dict[str, int]
    assets: List[WatchtowerAsset]
    scan_duration_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "posture_score": self.posture_score,
            "safety_rating": self.safety_rating,
            "summary": self.summary,
            "counts": self.counts,
            "assets": [a.to_dict() for a in self.assets],
            "scan_duration_ms": self.scan_duration_ms,
        }

    def to_sarif(self, tool_version: str = "0.1.0") -> Dict[str, Any]:
        """Serialize findings as a valid SARIF 2.1.0 report for CI / code scanning."""
        rules_seen: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for asset in self.assets:
            rule_id = f"watchtower/{asset.category}"
            level = SEVERITY_TO_SARIF_LEVEL.get(asset.severity, "note")
            if rule_id not in rules_seen:
                rules_seen[rule_id] = {
                    "id": rule_id,
                    "name": asset.category.replace("_", " ").title().replace(" ", ""),
                    "shortDescription": {"text": asset.risk_reason},
                    "help": {"text": asset.remediation},
                    "defaultConfiguration": {"level": level},
                }

            region: Dict[str, Any] = {"startLine": asset.line if asset.line and asset.line > 0 else 1}
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{asset.name}: {asset.risk_reason}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": asset.file_path.replace("\\", "/")},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "assetId": asset.id,
                    "severity": asset.severity,
                    "category": asset.category,
                    "remediation": asset.remediation,
                },
            })

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Watchtower",
                            "version": tool_version,
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _grade_from_posture(posture: float) -> str:
    if posture >= 95.0:
        return "A+"
    if posture >= 85.0:
        return "A"
    if posture >= 70.0:
        return "B"
    if posture >= 55.0:
        return "C"
    if posture >= 40.0:
        return "D"
    return "F"


class WatchtowerScanner:
    """Discovers Shadow AI, unpinned MCP servers, unsafe model weights, and exposed secrets."""

    def _inspect_mcp_file(self, abs_path: str, rel_path: str, assets: List[WatchtowerAsset]) -> None:
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            return
        if not isinstance(data, dict):
            return

        servers_block = data.get("mcpServers") or data.get("servers")
        if not isinstance(servers_block, dict):
            return

        for srv_name, cfg in servers_block.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command") or cfg.get("url") or "").strip()
            args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
            env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}

            severity = "MEDIUM"
            reasons: List[str] = ["External MCP tool server discovered in workspace configuration"]

            if cmd in ("bash", "sh", "zsh", "powershell", "cmd") or ("npx" in cmd and "-y" in args):
                severity = "HIGH"
                reasons.append(f"Dynamic/shell MCP execution (`{cmd} {' '.join(args)}`)")

            secret_keys = [
                k for k, v in env_map.items()
                if isinstance(v, str)
                and v.strip()
                and not v.strip().startswith("${")
                and (
                    "KEY" in str(k).upper()
                    or "TOKEN" in str(k).upper()
                    or "SECRET" in str(k).upper()
                    or "PASS" in str(k).upper()
                )
            ]
            if secret_keys:
                severity = "CRITICAL"
                reasons.append(f"Plaintext credential keys in MCP env: {', '.join(secret_keys)}")

            assets.append(
                WatchtowerAsset(
                    id=f"WT-MCP-{len(assets) + 1:03d}",
                    category="mcp_server",
                    name=f"MCP Server: {srv_name}",
                    file_path=rel_path,
                    severity=severity,
                    risk_reason="; ".join(reasons),
                    remediation="Pin MCP server versions, restrict allowed tool schemas, and externalize credentials to a secret store.",
                    metadata={"command": cmd, "args": args, "env_keys": list(env_map.keys())},
                )
            )

    def _scan_text_file(self, abs_path: str, rel_path: str, assets: List[WatchtowerAsset]) -> None:
        try:
            if os.path.getsize(abs_path) > MAX_TEXT_BYTES:
                return
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            return

        lower_rel = rel_path.replace("\\", "/").lower()
        is_test_file = "/tests/" in f"/{lower_rel}" or os.path.basename(lower_rel).startswith("test_")
        is_scanner_self = "/watchtower/" in f"/{lower_rel}"

        lines = content.splitlines()
        for sdk_name, pattern in SDK_PATTERNS:
            for idx, line in enumerate(lines, start=1):
                if pattern.search(line):
                    assets.append(
                        WatchtowerAsset(
                            id=f"WT-SDK-{len(assets) + 1:03d}",
                            category="llm_sdk",
                            name=sdk_name,
                            file_path=rel_path,
                            line=idx,
                            severity="LOW",
                            risk_reason="AI SDK integration detected: verify egress policies and logging controls",
                            remediation="Route outbound model calls through an approved gateway with policy enforcement and audit logging.",
                        )
                    )
                    break

        if not is_test_file and not is_scanner_self:
            for secret_name, spattern in SECRET_PATTERNS:
                for idx, line in enumerate(lines, start=1):
                    m = spattern.search(line)
                    if m:
                        tok = m.group(0)
                        if (
                            "0123456789" in tok
                            or "example" in line.lower()
                            or "dummy" in line.lower()
                            or "placeholder" in line.lower()
                        ):
                            continue
                        assets.append(
                            WatchtowerAsset(
                                id=f"WT-SEC-{len(assets) + 1:03d}",
                                category="exposed_secret",
                                name=secret_name,
                                file_path=rel_path,
                                line=idx,
                                severity="CRITICAL",
                                risk_reason=f"Hardcoded high-entropy token ({tok[:6]}...{tok[-4:]}) found in source tree",
                                remediation="Revoke exposed token immediately and migrate credentials to environment variables or a secret vault.",
                            )
                        )
                        break

            for drift_title, dpat, drift_ref in HIGH_RISK_DRIFT_PATTERNS:
                for idx, line in enumerate(lines, start=1):
                    match = dpat.search(line)
                    if match:
                        assets.append(
                            WatchtowerAsset(
                                id=f"WT-DRIFT-{len(assets) + 1:03d}",
                                category="high_risk_drift",
                                name=drift_title,
                                file_path=rel_path,
                                line=idx,
                                severity="HIGH",
                                risk_reason=f"Potential high-risk scope indicator (`{match.group(0)}`): {drift_ref}",
                                remediation="Document the AI workflow, confirm risk classification, and add human-oversight and policy gates.",
                            )
                        )
                        break

            for ban_title, bpat, ban_ref in PROHIBITED_PRACTICE_PATTERNS:
                for idx, line in enumerate(lines, start=1):
                    match = bpat.search(line)
                    if match:
                        assets.append(
                            WatchtowerAsset(
                                id=f"WT-BAN-{len(assets) + 1:03d}",
                                category="prohibited_practice",
                                name=ban_title,
                                file_path=rel_path,
                                line=idx,
                                severity="CRITICAL",
                                risk_reason=f"Flagged prohibited practice indicator (`{match.group(0)}`): {ban_ref}",
                                remediation="Pause deployment of this feature and escalate for legal and compliance review.",
                            )
                        )
                        break

    def scan(self, target_path: str = ".", max_files: int = 2500) -> WatchtowerReport:
        t0 = time.perf_counter()
        abs_root = os.path.abspath(target_path)
        assets: List[WatchtowerAsset] = []
        scanned_files = 0

        if not os.path.exists(abs_root):
            raise FileNotFoundError(f"Watchtower target path does not exist: {target_path}")

        def _handle_file(abs_file: str) -> None:
            nonlocal scanned_files
            scanned_files += 1
            rel_path = os.path.relpath(abs_file, abs_root) if os.path.isdir(abs_root) else os.path.basename(abs_file)
            fname = os.path.basename(abs_file).lower()
            _, ext = os.path.splitext(fname)
            norm_path = abs_file.replace("\\", "/").lower()

            if ext in MODEL_EXTENSIONS:
                sev, reason, rem = MODEL_EXTENSIONS[ext]
                size_bytes = os.path.getsize(abs_file) if os.path.isfile(abs_file) else 0
                assets.append(
                    WatchtowerAsset(
                        id=f"WT-MOD-{len(assets) + 1:03d}",
                        category="model_weight",
                        name=os.path.basename(abs_file),
                        file_path=rel_path,
                        severity=sev,
                        risk_reason=reason,
                        remediation=rem,
                        metadata={"extension": ext, "size_bytes": size_bytes},
                    )
                )
                return

            if fname in MCP_FILENAMES or (ext == ".json" and ("/.cursor/" in norm_path or "/.vscode/" in norm_path)):
                self._inspect_mcp_file(abs_file, rel_path, assets)
                return

            if ext in CODE_EXTENSIONS:
                self._scan_text_file(abs_file, rel_path, assets)

        if os.path.isfile(abs_root):
            _handle_file(abs_root)
        else:
            for root, dirs, files in os.walk(abs_root):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in sorted(files):
                    if scanned_files >= max_files:
                        break
                    _handle_file(os.path.join(root, fname))
                if scanned_files >= max_files:
                    break

        crit_cnt = sum(1 for a in assets if a.severity == "CRITICAL")
        high_cnt = sum(1 for a in assets if a.severity == "HIGH")
        med_cnt = sum(1 for a in assets if a.severity == "MEDIUM")
        low_cnt = sum(1 for a in assets if a.severity == "LOW")

        mcp_cnt = sum(1 for a in assets if a.category == "mcp_server")
        weight_cnt = sum(1 for a in assets if a.category == "model_weight")
        unsafe_weights = sum(
            1 for a in assets if a.category == "model_weight" and a.severity in ("CRITICAL", "HIGH", "MEDIUM")
        )
        sdk_cnt = sum(1 for a in assets if a.category == "llm_sdk")
        sec_cnt = sum(1 for a in assets if a.category == "exposed_secret")
        drift_cnt = sum(1 for a in assets if a.category == "high_risk_drift")
        ban_cnt = sum(1 for a in assets if a.category == "prohibited_practice")

        raw_risk = min(100.0, crit_cnt * 28.0 + high_cnt * 14.0 + med_cnt * 6.0 + low_cnt * 1.5)
        risk_score = round(raw_risk, 1)
        posture_score = round(max(0.0, 100.0 - risk_score), 1)
        grade = _grade_from_posture(posture_score)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        counts = {
            "total_assets": len(assets),
            "mcp_servers": mcp_cnt,
            "model_weights": weight_cnt,
            "unsafe_weights": unsafe_weights,
            "llm_sdks": sdk_cnt,
            "exposed_secrets": sec_cnt,
            "high_risk_drift": drift_cnt,
            "prohibited_practices": ban_cnt,
            "critical": crit_cnt,
            "high": high_cnt,
            "medium": med_cnt,
            "low": low_cnt,
        }
        summary = (
            f"Watchtower inspected {scanned_files} files in {elapsed_ms:.1f}ms: "
            f"found {mcp_cnt} MCP servers, {weight_cnt} model weights ({unsafe_weights} unverified/legacy), "
            f"{sdk_cnt} AI SDK bindings, and {sec_cnt} exposed secrets."
        )
        return WatchtowerReport(
            target_path=target_path,
            scanned_files=scanned_files,
            risk_score=risk_score,
            posture_score=posture_score,
            safety_rating=grade,
            summary=summary,
            counts=counts,
            assets=assets,
            scan_duration_ms=elapsed_ms,
        )
