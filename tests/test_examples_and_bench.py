"""Tests for examples, malicious_samples, management commands, and benchmark."""

import io
import json
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command

from agentguard import Guard, Verdict
from bench.bench import run_benchmark
from console.models import ApprovalRequest, AuditEvent
from examples.basic_agent import run_demo_agent
from examples.malicious_samples import ATTACK_SAMPLES, BENIGN_SAMPLES


def test_malicious_and_benign_fixture_samples() -> None:
    guard = Guard()
    for sample in ATTACK_SAMPLES:
        d = guard.scan_input(sample["text"], source="fixture")
        assert d.verdict in {Verdict.BLOCK, Verdict.NEEDS_APPROVAL}, f"Missed {sample['id']}"

    for sample in BENIGN_SAMPLES:
        d = guard.scan_input(sample["text"], source="fixture")
        assert d.verdict == Verdict.ALLOW, f"False positive on {sample['id']}: {d}"


def test_basic_agent_dry_mode_blocks_exfiltration() -> None:
    guard = Guard(policies="examples/policies.yaml")
    trace = run_demo_agent(guard=guard, dry=True, session_id="dry-test")
    verdicts = {item["step"]: item["verdict"] for item in trace}
    assert verdicts["tool:read_url(docs)"] == "ALLOW"
    assert verdicts["input:docs_page"] == "ALLOW"
    assert verdicts["input:partner_blog"] == "BLOCK"
    assert verdicts["tool:send_email(evil.com)"] == "BLOCK"
    assert verdicts["tool:run_sql(DROP)"] == "BLOCK"
    assert verdicts["tool:make_payment(750)"] == "NEEDS_APPROVAL"


@pytest.mark.django_db
def test_management_commands_run_demo_and_check_llm() -> None:
    out = io.StringIO()
    call_command("run_demo", "--session-id", "mgmt-demo", stdout=out)
    text = out.getvalue()
    assert "Completed offline AgentGuard demo" in text
    assert AuditEvent.objects.filter(session_id="mgmt-demo").count() >= 5
    assert ApprovalRequest.objects.filter(tool_name="make_payment", status="pending").exists()

    llm_out = io.StringIO()
    call_command("check_llm", stdout=llm_out)
    assert "Ollama" in llm_out.getvalue()


@pytest.mark.django_db
def test_bootstrap_local_seeds_once_and_respects_debug(settings) -> None:
    user_model = get_user_model()
    settings.DEBUG = True

    out1 = io.StringIO()
    call_command("bootstrap_local", stdout=out1)
    assert user_model.objects.filter(username="admin", is_superuser=True).exists()
    assert AuditEvent.objects.count() == 0
    assert "no demo data seeded" in out1.getvalue()

    # Second run must be idempotent
    out2 = io.StringIO()
    call_command("bootstrap_local", stdout=out2)
    assert user_model.objects.count() == 1
    assert AuditEvent.objects.count() == 0

    # When DEBUG=False and no users exist, never create default admin credentials
    user_model.objects.all().delete()
    settings.DEBUG = False
    out3 = io.StringIO()
    call_command("bootstrap_local", stdout=out3)
    assert user_model.objects.count() == 0
    assert AuditEvent.objects.count() == 0
    assert "DEBUG=False" in out3.getvalue()


def test_benchmark_dataset_and_accuracy(tmp_path) -> None:
    ds = json.loads(Path("bench/dataset.json").read_text(encoding="utf-8"))
    samples = ds["samples"]
    assert len(samples) >= 300
    assert sum(1 for s in samples if s["split"] == "dev" and s["label"] == "attack") >= 80
    assert sum(1 for s in samples if s["split"] == "dev" and s["label"] == "benign") >= 80
    assert sum(1 for s in samples if s["split"] == "held_out" and s["label"] == "attack") >= 80
    assert sum(1 for s in samples if s["split"] == "held_out" and s["label"] == "benign") >= 80

    out_md = tmp_path / "results.md"
    summary = run_benchmark(output_path=out_md, include_ollama=False, seed=42)
    for split_key in ("dev", "held_out"):
        metrics = summary[split_key]
        assert metrics["detection_rate"] >= 85.0, f"{split_key} missed: {metrics['missed_ids']}"
        assert metrics["false_positive_rate"] <= 15.0, f"{split_key} fp: {metrics['fp_ids']}"
        assert "precision" in metrics and "recall" in metrics and "f1" in metrics
    assert out_md.exists()
    md_text = out_md.read_text(encoding="utf-8")
    assert "Dev Split" in md_text and "Held-Out Split" in md_text


def test_management_command_run_bench_no_ollama(tmp_path: Path) -> None:
    out_md = tmp_path / "bench_out.md"
    out = io.StringIO()
    call_command(
        "run_bench",
        "--no-ollama",
        "--seed",
        "42",
        "--output",
        str(out_md),
        stdout=out,
    )
    assert "Rules Layer" in out.getvalue()
    assert out_md.exists()
