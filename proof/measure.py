"""Run bounded evidence checks inside the network-disabled proof container."""

import asyncio
import base64
import json
import math
import os
import platform
import subprocess
import sys
import time
from contextlib import ExitStack
from importlib.metadata import distributions

import psycopg
import pytest
from cryptography import x509
from hypothesis import given, settings
from hypothesis import strategies as st
from test_delegation import fixture_chain, verify
from test_http_signatures import sign_request
from test_transparency import witnesses

from ada_ledger.canonical_json import canonicalize_json, parse_json_strict
from ada_ledger.delegation import DelegationChainError
from ada_ledger.demo import EnterpriseDemo
from ada_ledger.evidence import verify_witnessed_evidence
from ada_ledger.http_signatures import HttpSignatureError, verify_http_message
from ada_ledger.interop import InteropCredentialError, verify_jwt_svid
from ada_ledger.transparency import create_witness_checkpoint


def command(*args):
    subprocess.run(args, stdout=sys.stderr, check=True, timeout=150)


def offline():
    demo = EnterpriseDemo()
    asyncio.run(demo.execute(demo.payment_jti))
    bundle = demo.ledger.export_bundle()
    signers, keys = witnesses()
    policy = {"trusted_witness_keys": keys, "min_quorum": 2, "expected_log_id": "proof"}
    package = {
        "profile": "adae-witnessed-evidence/1",
        "bundle": bundle,
        "leaf_index": 0,
        "proof": [],
        "checkpoint": create_witness_checkpoint(
            log_id="proof", records=[bundle], witness_signers=signers
        ),
    }
    with ExitStack() as cleanup:
        files = {}
        for name, data in [("bundle", bundle), ("export", package), ("policy", policy)]:
            fd = os.memfd_create(name)
            cleanup.callback(os.close, fd)
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(json.dumps(data).encode())
            files[name] = fd
        for names, mode, authenticated in [
            (["bundle"], "--consistency-only", False),
            (["policy", "export"], "--trust", True),
        ]:
            fds = tuple(files[name] for name in names)
            result = json.loads(subprocess.check_output(
                ["adae-verify-evidence", mode, *(f"/proc/self/fd/{fd}" for fd in fds)],
                pass_fds=fds, timeout=15,
            ))
            assert (
                result["valid"]
                and result["authenticated"] is authenticated
                and result["receipt_count"] > 0
            )
    samples = []
    for _ in range(100):
        start = time.perf_counter_ns()
        assert verify_witnessed_evidence(package, **policy)["authenticated"]
        samples.append((time.perf_counter_ns() - start) / 1e6)
    return {f"p{p}_ms": sorted(samples)[math.ceil(p) - 1] for p in (50, 95, 99)}


def generated():
    count = 0
    chain, root = fixture_chain()
    req, body, signer, _ = sign_request()
    original_id = chain[0]["payload"]["id"]

    @settings(max_examples=10000, derandomize=True, deadline=500)
    @given(st.tuples(st.integers(-(2**53 - 1), 2**53 - 1), st.text(max_size=100)))
    def check(pair):
        nonlocal count
        value = list(pair)
        assert parse_json_strict(canonicalize_json(value)) == value
        material = canonicalize_json(value)
        # Known-negative oracles: unsigned changes cannot retain authority.
        chain[0]["payload"]["id"] = original_id + material.hex()
        with pytest.raises(DelegationChainError):
            verify(chain, root)
        req.body = body + material
        with pytest.raises(HttpSignatureError):
            verify_http_message(
                req, body=req.body, public_keys={signer.key_id: signer.public}
            )
        token = base64.urlsafe_b64encode(material).rstrip(b"=").decode() + ".e30.AA"
        with pytest.raises(InteropCredentialError):
            verify_jwt_svid(
                token, trust_domain="example.org", bundle={"keys": []}, audience="proof"
            )
        for parser in (x509.load_der_x509_certificate, x509.load_der_x509_crl):
            with pytest.raises(ValueError):
                parser(material)
        count += 1

    check()
    assert count == 10000
    return {"examples": count, "parser_invocations": count * 6}


def main():
    from supabase_layout import create_layout_database

    base = os.environ["ADA_TEST_DATABASE_URL"]
    def signed_soak():
        os.environ["ADA_TEST_BASE_DATABASE_URL"] = base
        os.environ["ADA_TEST_DATABASE_URL"] = create_layout_database(base)
        import soak
        return asyncio.run(asyncio.wait_for(soak.run(), 165))

    start = time.monotonic()
    report = {
        "commit": os.environ["ADAE_SHA"],
        "python": platform.python_version(),
        "packages": {d.metadata["Name"]: d.version for d in distributions()},
        "setup_seconds": int(os.environ["SETUP_SECONDS"]),
        "checks": {},
        "untested": [
            "combined SPIRE/CA rollover, PostgreSQL and revocation soak",
            "server-side socket/FD leak counts",
            "CRL faults and SPIRE agent loss",
            "production X.509/CRL policy fuzzing (pack exercises DER parsing only)",
        ],
    }
    parser_worker = subprocess.Popen(
        [sys.executable, __file__, "--generated"], stdout=subprocess.PIPE
    )

    def collect_generated():
        try:
            output, _ = parser_worker.communicate(
                timeout=max(1, 165 - (time.monotonic() - start))
            )
        except subprocess.TimeoutExpired:
            parser_worker.kill()
            parser_worker.wait()
            raise
        if parser_worker.returncode:
            raise RuntimeError(f"parser campaign exited {parser_worker.returncode}")
        return json.loads(output)

    for name, call in [
        ("postgres_version", lambda: pg_version()),
        (
            "conformance",
            lambda: command(
                sys.executable,
                "conformance/run.py",
                sys.executable,
                "conformance/reference.py",
            ),
        ),
        (
            "ledger_gateway_tests",
            lambda: command(
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "tests/test_postgres_concurrency.py",
                "tests/test_execution_gateway.py",
                "tests/test_attested_authorization.py",
                "tests/test_interop.py",
                "tests/test_canonical_json.py",
            ),
        ),
        ("postgres_soak", signed_soak),
        (
            "offline_verification_latency",
            lambda: json.loads(os.environ["OFFLINE_RESULT"]),
        ),
        ("generated_parser_checks", collect_generated),
    ]:
        try:
            result = call()
            report["checks"][name] = {"status": "pass", "result": result}
        except Exception as exc:  # noqa: BLE001 - record failed checks and exit nonzero
            report["checks"][name] = {
                "status": "fail",
                "error": f"{type(exc).__name__}: {exc}",
            }
    report["measurement_seconds"] = time.monotonic() - start
    print(json.dumps(report, indent=2))
    return int(any(v["status"] == "fail" for v in report["checks"].values()))


def pg_version():
    with psycopg.connect(os.environ["ADA_TEST_DATABASE_URL"]) as db:
        version = db.execute("show server_version").fetchone()[0]
        assert version.startswith("17.")
        return version


if __name__ == "__main__":
    if sys.argv[1:] == ["--generated"]:
        print(json.dumps(generated()))
    elif sys.argv[1:] == ["--offline"]:
        print(json.dumps(offline()))
    else:
        sys.exit(main())
