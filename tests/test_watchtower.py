import json
from pathlib import Path

from watchtower import WatchtowerScanner
from watchtower.cli import main as cli_main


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


def test_detects_unsafe_and_safe_model_checkpoints(tmp_path: Path) -> None:
    (tmp_path / "legacy.pt").write_bytes(b"pt")
    (tmp_path / "raw.pkl").write_bytes(b"pkl")
    (tmp_path / "clean.safetensors").write_bytes(b"st")

    report = WatchtowerScanner().scan(str(tmp_path))
    assert report.counts["model_weights"] == 3
    assert report.counts["unsafe_weights"] == 2
    by_name = {a.name: a for a in report.assets}
    assert by_name["legacy.pt"].severity == "HIGH"
    assert by_name["raw.pkl"].severity == "HIGH"
    assert by_name["clean.safetensors"].severity == "LOW"


def test_detects_llm_sdk_imports(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        "import openai\nfrom anthropic import Anthropic\nfrom langchain import LLMChain\n",
        encoding="utf-8",
    )

    report = WatchtowerScanner().scan(str(tmp_path))
    names = {a.name for a in report.assets if a.category == "llm_sdk"}
    assert "OpenAI SDK" in names
    assert "Anthropic SDK" in names
    assert "LangChain / LangGraph" in names


def test_detects_hardcoded_secret_key(tmp_path: Path) -> None:
    # Build synthetic token dynamically so static scanners do not flag test source
    synthetic_key = "sk-" + "live-" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    (tmp_path / "app.py").write_text(f'TOKEN = "{synthetic_key}"\n', encoding="utf-8")

    report = WatchtowerScanner().scan(str(tmp_path))
    assert report.counts["exposed_secrets"] == 1
    sec = [a for a in report.assets if a.category == "exposed_secret"][0]
    assert sec.severity == "CRITICAL"


def test_sarif_output_structure(tmp_path: Path) -> None:
    (tmp_path / "model.pkl").write_bytes(b"x")
    report = WatchtowerScanner().scan(str(tmp_path))
    sarif = report.to_sarif()

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Watchtower"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "watchtower/model_weight"
    assert run["results"][0]["level"] == "error"


def test_cli_json_sarif_and_fail_on(tmp_path: Path, capsys) -> None:
    (tmp_path / "unsafe.pt").write_bytes(b"pt")

    rc_json = cli_main(["scan", str(tmp_path), "--format", "json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"]["model_weights"] == 1

    rc_sarif = cli_main(["scan", str(tmp_path), "--format", "sarif"])
    assert rc_sarif == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"

    rc_fail = cli_main(["scan", str(tmp_path), "--fail-on", "HIGH"])
    assert rc_fail == 2
