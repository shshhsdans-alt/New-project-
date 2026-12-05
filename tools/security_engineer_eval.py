"""Run ADAE's self-hosted security-engineer evaluation in disposable Compose services."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_POSTGRES_VERSION_NUM = 170012
TEST_DATABASE = "adae_eval"
BASE_DATABASE = "postgres"
DATABASE_HOST = "postgres"
DATABASE_USER = "postgres"


_SECRET_URL = re.compile(r"(postgres(?:ql)?://[^:/\s]+:)[^@/\s]+(@)", re.IGNORECASE)


def parse_compose_dsn(value: str, *, expected_database: str) -> SplitResult:
    """Accept only a Compose-local PostgreSQL URL for the named throwaway DB."""
    if not isinstance(value, str) or not value:
        raise ValueError("a Compose PostgreSQL URL is required")
    parsed = urlsplit(value)
    if parsed.scheme != "postgresql":
        raise ValueError("evaluation database URL must use postgresql://")
    if parsed.hostname != DATABASE_HOST or parsed.port != 5432:
        raise ValueError("evaluation database host and port must be postgres:5432")
    if parsed.username != DATABASE_USER or not parsed.password:
        raise ValueError("evaluation database URL must use the Compose postgres test user and password")
    if parsed.path != f"/{expected_database}":
        raise ValueError(f"evaluation database URL must target /{expected_database}")
    if parsed.query or parsed.fragment:
        raise ValueError("evaluation database URL must not contain query parameters or fragments")
    return parsed


def validate_compose_database_urls(test_dsn: str, base_dsn: str) -> tuple[SplitResult, SplitResult]:
    """Require distinct Compose-only test and database-administration endpoints."""
    test = parse_compose_dsn(test_dsn, expected_database=TEST_DATABASE)
    base = parse_compose_dsn(base_dsn, expected_database=BASE_DATABASE)
    if test.netloc != base.netloc:
        raise ValueError("test and base database URLs must use the same Compose server")
    return test, base


def build_primary_verification_env(source: dict[str, str]) -> dict[str, str]:
    """Match CI's base test job: migration-only integration tests run separately."""
    env = source.copy()
    env.pop("ADA_TEST_BASE_DATABASE_URL", None)
    env.pop("ADA_TEST_SCHEMA_DSN", None)
    return env


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_output(value: str) -> str:
    """Remove PostgreSQL URL passwords from command output before persisting it."""
    return _SECRET_URL.sub(r"\1[REDACTED]\2", value)


def build_evaluation_summary(
    *,
    git_commit: str,
    postgres_version_num: int,
    status: str,
    stages: list[dict[str, Any]],
    artifacts: list[Path],
    started_at: str,
    finished_at: str,
    artifact_root: Path | None = None,
) -> dict[str, Any]:
    """Build a credential-free evaluator report with stable artifact digests."""
    artifact_records: list[dict[str, Any]] = []
    for path in sorted(artifacts):
        if not path.is_file():
            continue
        try:
            relative = path.relative_to(artifact_root).as_posix() if artifact_root else path.name
        except ValueError:
            relative = path.name
        artifact_records.append({
            "path": relative,
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        })
    return {
        "schema_version": "adae.security-engineer-evaluation/1",
        "package_version": version("agent-delegation-attestation-ledger"),
        "git_commit": git_commit or "unknown",
        "status": status,
        "postgres_version_num": postgres_version_num,
        "started_at": started_at,
        "finished_at": finished_at,
        "environment": {
            "kind": "disposable-docker-compose",
            "database_engine": "PostgreSQL",
            "postgres_version_num": postgres_version_num,
            "customer_database_used": False,
            "hosted_services_used": False,
            "cloud_credentials_required": False,
        },
        "stages": stages,
        "artifacts": artifact_records,
        "limitations": [
            "This evaluates the repository reference implementation and local test database; it is not a security certification.",
            "The optional browser dashboard is an in-memory simulator with fixture identity, not a production host.",
            "Live customer SPIRE CA rollover/CRL publication and commercial-provider tenant interoperability are not run by this default evaluation.",
        ],
    }


class EvaluationStageError(RuntimeError):
    """A named evaluation stage failed; its sanitized log is retained."""


def _run_stage(
    name: str,
    command: list[str],
    *,
    env: dict[str, str],
    report_dir: Path,
    stages: list[dict[str, Any]],
) -> None:
    logs = report_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"{name}.log"
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    output = redact_output(completed.stdout or "")
    log_path.write_text(output, encoding="utf-8")
    stage = {
        "name": name,
        "status": "passed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "log": log_path.relative_to(report_dir).as_posix(),
    }
    stages.append(stage)
    if completed.returncode == 0:
        print(f"[PASS] {name}")
        return
    print(f"[FAIL] {name} (exit {completed.returncode}); see {stage['log']}")
    tail = "\n".join(output.splitlines()[-30:])
    if tail:
        print(tail)
    raise EvaluationStageError(f"evaluation stage '{name}' failed")


def _postgres_version_num(dsn: str) -> int:
    try:
        import psycopg
    except ImportError as exc:  # pragma: no cover - Docker image installs test extras
        raise RuntimeError("psycopg is required for the self-hosted evaluation") from exc
    with psycopg.connect(dsn, connect_timeout=5) as conn:
        row = conn.execute("SHOW server_version_num").fetchone()
    if not row:
        raise RuntimeError("could not read PostgreSQL server_version_num")
    version_num = int(row[0])
    if version_num != EXPECTED_POSTGRES_VERSION_NUM:
        raise RuntimeError("the evaluation database must be PostgreSQL 17.12 (server_version_num=170012)")
    return version_num


def _run_supabase_layout_tests(
    *,
    base_dsn: str,
    report_dir: Path,
    env: dict[str, str],
    stages: list[dict[str, Any]],
) -> None:
    tests_root = ROOT / "tests"
    sys.path.insert(0, str(tests_root))
    try:
        from supabase_layout import create_layout_database, drop_layout_database
    except ImportError as exc:  # pragma: no cover - repository checkout contract
        raise RuntimeError("could not load the committed Supabase-layout test helper") from exc

    schema_dsn: str | None = None
    try:
        schema_dsn = create_layout_database(base_dsn, prefix="adae_security_engineer_eval")
        schema_env = env.copy()
        schema_env.update({
            "ADA_TEST_DATABASE_URL": schema_dsn,
            "ADA_TEST_BASE_DATABASE_URL": base_dsn,
            "ADA_TEST_SCHEMA_DSN": schema_dsn,
        })
        test_files = [
            "tests/test_h1_supabase_layout.py",
            "tests/test_supabase_migration_mirror.py",
            "tests/test_request_path_postgres.py",
            "tests/test_binding_postgres.py",
            "tests/test_integrated_schema_security.py",
            "tests/test_revocation_authority.py",
            "tests/test_connection_guard.py",
            "tests/test_liability.py",
            "tests/test_provenance.py",
            "tests/test_verify_evidence_cli.py",
            "tests/test_conformance.py",
        ]
        _run_stage(
            "fresh-supabase-layout-integration",
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-rs",
                f"--junitxml={report_dir / 'supabase-layout-integration.xml'}",
                *test_files,
            ],
            env=schema_env,
            report_dir=report_dir,
            stages=stages,
        )
    finally:
        if schema_dsn is not None:
            drop_layout_database(base_dsn, schema_dsn)


def _collect_artifacts(report_dir: Path) -> list[Path]:
    summary = report_dir / "evaluation-summary.json"
    return [path for path in report_dir.rglob("*") if path.is_file() and path != summary]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run ADAE's isolated PostgreSQL, conformance and red-team evaluation."
    )
    parser.add_argument(
        "--report-dir",
        default=os.environ.get("ADAE_SECURITY_EVAL_REPORT_DIR", str(ROOT / "build" / "security-engineer-eval")),
        help="host-mounted directory for evaluation logs and JSON/XML reports",
    )
    args = parser.parse_args(argv)

    report_dir = Path(args.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC).replace(microsecond=0).isoformat()
    stages: list[dict[str, Any]] = []
    postgres_version_num = 0
    status = "failed"
    failure: str | None = None

    try:
        test_dsn = os.environ.get("ADA_TEST_DATABASE_URL", "")
        base_dsn = os.environ.get("ADA_TEST_BASE_DATABASE_URL", "")
        validate_compose_database_urls(test_dsn, base_dsn)
        postgres_version_num = _postgres_version_num(test_dsn)
        stages.append({
            "name": "compose-database-preflight",
            "status": "passed",
            "postgres_version_num": postgres_version_num,
            "host": DATABASE_HOST,
            "test_database": TEST_DATABASE,
            "base_database": BASE_DATABASE,
        })
        print("[PASS] compose-database-preflight (PostgreSQL 17.12; private Compose network)")

        env = os.environ.copy()
        env["ADA_TEST_DATABASE_URL"] = test_dsn
        env["ADA_TEST_BASE_DATABASE_URL"] = base_dsn
        env["ADAE_BENCHMARK_VERSION"] = version("agent-delegation-attestation-ledger")
        env["ADAE_BENCHMARK_LABEL"] = "ADAE 0.21 reference implementation"
        env["ADAE_BENCHMARK_REGION"] = "local-disposable"
        env["ADAE_BENCHMARK_ENVIRONMENT"] = "Docker Compose / PostgreSQL 17.12"
        env["ADAE_REPORT_DIR"] = str(report_dir / "benchmark")
        env.pop("ADA_TEST_SCHEMA_DSN", None)

        for name, command in (
            ("delegation-schema", [sys.executable, "tools/check_delegation_schema.py"]),
            ("conformance-manifest", [sys.executable, "tools/check_021_conformance_manifest.py"]),
            ("protocol-vector-fingerprints", [sys.executable, "-m", "conformance.runner", "check-vectors"]),
        ):
            _run_stage(name, command, env=env, report_dir=report_dir, stages=stages)

        _run_stage(
            "full-python-postgres-and-reference-conformance",
            ["bash", "scripts/run_verification.sh"],
            env=build_primary_verification_env(env),
            report_dir=report_dir,
            stages=stages,
        )
        _run_stage(
            "open-021-protocol-conformance",
            [
                "adae-conformance-021",
                "run",
                "--target",
                "local",
                "--report",
                str(report_dir / "adae-021-conformance-report.json"),
            ],
            env=env,
            report_dir=report_dir,
            stages=stages,
        )
        _run_supabase_layout_tests(
            base_dsn=base_dsn,
            report_dir=report_dir,
            env=env,
            stages=stages,
        )
        redteam_env = env.copy()
        redteam_env["ADA_TEST_DATABASE_URL"] = base_dsn
        # The red-team CLI runs from the installed wheel; its package path no
        # longer contains the checkout migrations, so bind the mounted source root.
        redteam_env["ADAE_SQL_ROOT"] = str(ROOT)
        _run_stage(
            "database-backed-red-team",
            [
                "adae-redteam",
                "--bootstrap",
                "--report",
                str(report_dir / "redteam-report.json"),
            ],
            env=redteam_env,
            report_dir=report_dir,
            stages=stages,
        )
        status = "passed"
    except Exception as exc:  # noqa: BLE001 - save a sanitized run summary on every exit path
        failure = redact_output(str(exc))[:300]
        print(f"[EVALUATION FAILED] {failure}")
        stages.append({"name": "evaluation", "status": "failed", "error": type(exc).__name__})
    finally:
        finished = datetime.now(UTC).replace(microsecond=0).isoformat()
        summary = build_evaluation_summary(
            git_commit=os.environ.get("ADAE_GIT_COMMIT", "unknown"),
            postgres_version_num=postgres_version_num,
            status=status,
            stages=stages,
            artifacts=_collect_artifacts(report_dir),
            started_at=started,
            finished_at=finished,
            artifact_root=report_dir,
        )
        if failure:
            summary["failure"] = failure
        summary_path = report_dir / "evaluation-summary.json"
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Evaluation summary: {summary_path}")
    return 0 if status == "passed" else 1


if __name__ == "__main__":  # pragma: no cover - exercised by Compose entrypoint
    raise SystemExit(main())
