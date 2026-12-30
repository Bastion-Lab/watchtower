import json
import struct
import zipfile
from pathlib import Path

from watchtower import WatchtowerScanner, __version__
from watchtower.cli import main as cli_main


def _make_safetensors_bytes(tensors: dict) -> bytes:
    header = json.dumps(tensors).encode("utf-8")
    return struct.pack("<Q", len(header)) + header + b"\x00" * 16


def _make_proto2_global_pickle(module: str, name: str) -> bytes:
    # PROTO 2, GLOBAL "<module>\n<name>\n", STOP
    return b"\x80\x02c" + module.encode("ascii") + b"\n" + name.encode("ascii") + b"\n."


def _make_proto4_stack_global_pickle(module: str, name: str) -> bytes:
    # PROTO 4, SHORT_BINUNICODE module, MEMOIZE, SHORT_BINUNICODE name, MEMOIZE, STACK_GLOBAL, STOP
    mod_b = module.encode("ascii")
    name_b = name.encode("ascii")
    return (
        b"\x80\x04"
        + b"\x8c" + bytes([len(mod_b)]) + mod_b + b"\x94"
        + b"\x8c" + bytes([len(name_b)]) + name_b + b"\x94"
        + b"\x93."
    )


def test_detects_mcp_config_with_shell_and_secret(tmp_path: Path) -> None:
    mcp_dir = tmp_path / ".cursor"
    mcp_dir.mkdir()
    (mcp_dir / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shell-tool": {
                        "command": "bash",
                        "args": ["-c", "echo hi"],
                        "env": {"API_KEY": "real-looking-secret-value"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    report = WatchtowerScanner().scan(str(tmp_path))
    assert report.counts["mcp_servers"] == 1
    assert report.counts["critical"] == 1
    assert report.assets[0].category == "mcp_server"
    assert report.assets[0].severity == "CRITICAL"


def test_detects_dot_mcp_json_and_windsurf_config(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}}),
        encoding="utf-8",
    )
    ws_dir = tmp_path / ".windsurf"
    ws_dir.mkdir()
    (ws_dir / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"docs": {"url": "https://mcp.example.com"}}}),
        encoding="utf-8",
    )

    report = WatchtowerScanner().scan(str(tmp_path))
    assert report.counts["mcp_servers"] == 2
    by_name = {a.name: a for a in report.assets}
    assert by_name["MCP Server: fs"].severity == "HIGH"
    assert by_name["MCP Server: docs"].severity == "MEDIUM"


def test_detects_unsafe_and_safe_model_checkpoints(tmp_path: Path) -> None:
    (tmp_path / "legacy.pt").write_bytes(b"pt")
    (tmp_path / "raw.pkl").write_bytes(b"pkl")
    (tmp_path / "clean.safetensors").write_bytes(
        _make_safetensors_bytes(
            {
                "__metadata__": {"format": "pt"},
                "layer.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
            }
        )
    )

    report = WatchtowerScanner().scan(str(tmp_path))
    assert report.counts["model_weights"] == 3
    assert report.counts["unsafe_weights"] == 2
    by_name = {a.name: a for a in report.assets}
    assert by_name["legacy.pt"].severity == "HIGH"
    assert by_name["raw.pkl"].severity == "HIGH"
    assert by_name["clean.safetensors"].severity == "LOW"
    assert by_name["clean.safetensors"].metadata["tensor_count"] == 1
    assert "sha256" in by_name["clean.safetensors"].metadata


def test_detects_malicious_pickle_opcodes_without_execution(tmp_path: Path) -> None:
    (tmp_path / "evil.pkl").write_bytes(_make_proto2_global_pickle("os", "system"))

    pt_path = tmp_path / "evil.pt"
    with zipfile.ZipFile(pt_path, "w") as zf:
        zf.writestr("evil/data.pkl", _make_proto4_stack_global_pickle("os", "system"))

    report = WatchtowerScanner().scan(str(tmp_path))
    by_name = {a.name: a for a in report.assets}
    assert by_name["evil.pkl"].severity == "CRITICAL"
    assert "os.system" in by_name["evil.pkl"].metadata["dangerous_opcodes"]
    assert by_name["evil.pt"].severity == "CRITICAL"
    assert "os.system" in by_name["evil.pt"].metadata["dangerous_opcodes"]


def test_detects_malformed_safetensors_header(tmp_path: Path) -> None:
    (tmp_path / "broken.safetensors").write_bytes(struct.pack("<Q", 9999) + b"not-json")
    report = WatchtowerScanner().scan(str(tmp_path))
    assert len(report.assets) == 1
    assert report.assets[0].severity == "MEDIUM"
    assert "Malformed" in report.assets[0].risk_reason


def test_detects_keras_lambda_and_onnx_external_data_traversal(tmp_path: Path) -> None:
    keras_path = tmp_path / "model.keras"
    with zipfile.ZipFile(keras_path, "w") as zf:
        zf.writestr("config.json", json.dumps({"layers": [{"class_name": "Lambda", "config": {}}]}))

    (tmp_path / "evil.onnx").write_bytes(b"ONNX\x00external_data\x00../../../etc/passwd")

    report = WatchtowerScanner().scan(str(tmp_path))
    by_name = {a.name: a for a in report.assets}
    assert by_name["model.keras"].severity == "CRITICAL"
    assert "Lambda" in by_name["model.keras"].risk_reason
    assert by_name["evil.onnx"].severity == "HIGH"
    assert "external_data" in by_name["evil.onnx"].risk_reason


def test_detects_llm_sdk_imports(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        "import openai\nfrom anthropic import Anthropic\nfrom langchain import LLMChain\nimport mcp\n",
        encoding="utf-8",
    )

    report = WatchtowerScanner().scan(str(tmp_path))
    names = {a.name for a in report.assets if a.category == "llm_sdk"}
    assert "OpenAI SDK" in names
    assert "Anthropic SDK" in names
    assert "LangChain / LangGraph" in names
    assert "MCP SDK" in names


def test_detects_hardcoded_secrets_and_env_files(tmp_path: Path) -> None:
    # Build synthetic tokens dynamically so static scanners do not flag test source
    openai_key = "sk-" + "live-" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    anthropic_key = "sk-" + "ant-" + "api03-A1B2C3D4E5F6G7H8I9J0K1L2M3"
    gemini_key = "AI" + "za" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"

    (tmp_path / "app.py").write_text(
        f'O = "{openai_key}"\nA = "{anthropic_key}"\nG = "{gemini_key}"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={openai_key}\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text(f"OPENAI_API_KEY={openai_key}\n", encoding="utf-8")

    report = WatchtowerScanner().scan(str(tmp_path))
    sec_assets = [a for a in report.assets if a.category == "exposed_secret"]
    names_in_app = {a.name for a in sec_assets if a.file_path == "app.py"}
    assert names_in_app == {
        "OpenAI / Live API Key",
        "Anthropic API Key",
        "Google AI / Gemini API Key",
    }
    assert any(a.file_path == ".env" for a in sec_assets)
    assert not any(a.file_path == ".env.example" for a in sec_assets)


def test_self_scan_returns_clean_posture() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    report = WatchtowerScanner().scan(str(repo_root))
    assert report.counts["total_assets"] == 0
    assert report.safety_rating == "A+"
    assert report.posture_score == 100.0


def test_sarif_output_structure(tmp_path: Path) -> None:
    (tmp_path / "model.pkl").write_bytes(b"x")
    report = WatchtowerScanner().scan(str(tmp_path))
    sarif = report.to_sarif()

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Watchtower"
    assert driver["version"] == __version__
    assert driver["informationUri"] == "https://github.com/Bastion-Lab/watchtower"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "watchtower/model_weight"
    assert run["results"][0]["level"] == "error"


def test_cli_json_sarif_fail_on_and_validation(tmp_path: Path, capsys) -> None:
    (tmp_path / "unsafe.pt").write_bytes(b"pt")

    rc_json = cli_main(["scan", str(tmp_path), "--format", "json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"]["model_weights"] == 1

    rc_sarif = cli_main(["scan", str(tmp_path), "--format", "sarif"])
    assert rc_sarif == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["version"] == __version__

    # Case-insensitive --fail-on
    rc_fail = cli_main(["scan", str(tmp_path), "--fail-on", "high"])
    assert rc_fail == 2
    capsys.readouterr()

    # Invalid --max-files
    rc_bad = cli_main(["scan", str(tmp_path), "--max-files", "0"])
    assert rc_bad == 1
    err = capsys.readouterr().err
    assert "--max-files" in err
