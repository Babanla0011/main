"""Tests for typed Noir proof-generation errors and stderr redaction."""

from __future__ import annotations

import json
import subprocess
import sys
import types
from unittest import mock

# Stub the tracing module so tests run without opentelemetry installed.
# noir.py only imports `traced` from tracing — a passthrough decorator.
_tracing_stub = types.ModuleType("tracing")
def _traced(*args, **kw):
    if args and callable(args[0]):
        return args[0]
    return lambda f: f
_tracing_stub.traced = _traced
sys.modules.setdefault("tracing", _tracing_stub)

import pytest

from noir import (
    NoirError,
    NoirGeneratorFailure,
    NoirMalformedOutput,
    NoirTimeoutError,
    generate_aggregated_proof,
    generate_silent_witness,
)


DUMMY_HASH = "aa" * 32
DUMMY_SECRET = "12345"


class TestNoirErrorHierarchy:
    def test_timeout_is_noir_error(self):
        assert issubclass(NoirTimeoutError, NoirError)
        assert issubclass(NoirTimeoutError, RuntimeError)

    def test_generator_failure_is_noir_error(self):
        assert issubclass(NoirGeneratorFailure, NoirError)
        assert issubclass(NoirGeneratorFailure, RuntimeError)

    def test_malformed_output_is_noir_error(self):
        assert issubclass(NoirMalformedOutput, NoirError)
        assert issubclass(NoirMalformedOutput, RuntimeError)


class TestGenerateSilentWitness:
    @mock.patch("noir.subprocess.run")
    def test_timeout_raises_typed_error(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="noir", timeout=30)

        with pytest.raises(NoirTimeoutError, match="timed out"):
            generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)

    @mock.patch("noir.subprocess.run")
    def test_nonzero_exit_raises_generator_failure(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="error: compilation failed"
        )

        with pytest.raises(NoirGeneratorFailure, match="compilation failed"):
            generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)

    @mock.patch("noir.subprocess.run")
    def test_nonzero_exit_stderr_is_sanitized(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout="",
            stderr="error at /home/user/secret-project/src/main.nr: token=abc123",
        )

        with pytest.raises(NoirGeneratorFailure) as exc_info:
            generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)

        msg = str(exc_info.value)
        assert "/home/user/secret-project" not in msg
        assert "[path]" in msg
        assert "token=[redacted]" in msg

    @mock.patch("noir.subprocess.run")
    def test_no_json_output_raises_malformed(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="no json here\n", stderr=""
        )

        with pytest.raises(NoirMalformedOutput, match="did not return JSON"):
            generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)

    @mock.patch("noir.subprocess.run")
    def test_invalid_json_raises_malformed(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="{not valid json}\n", stderr=""
        )

        with pytest.raises(NoirMalformedOutput, match="invalid JSON"):
            generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)

    @mock.patch("noir.subprocess.run")
    def test_success_returns_proof(self, mock_run):
        proof = {"proof": "0xabc", "public_inputs": ["1", "2"]}
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(proof) + "\n", stderr=""
        )

        result = generate_silent_witness(DUMMY_HASH, DUMMY_SECRET, DUMMY_SECRET)
        assert result == proof


class TestGenerateAggregatedProof:
    @mock.patch("noir.subprocess.run")
    def test_timeout_raises_typed_error(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="noir", timeout=30)

        with pytest.raises(NoirTimeoutError, match="timed out"):
            generate_aggregated_proof(
                [DUMMY_HASH], DUMMY_SECRET, DUMMY_SECRET
            )

    @mock.patch("noir.subprocess.run")
    def test_nonzero_exit_raises_generator_failure(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="aggregation circuit error"
        )

        with pytest.raises(NoirGeneratorFailure, match="aggregation circuit"):
            generate_aggregated_proof(
                [DUMMY_HASH], DUMMY_SECRET, DUMMY_SECRET
            )

    @mock.patch("noir.subprocess.run")
    def test_no_json_output_raises_malformed(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="garbage output\n", stderr=""
        )

        with pytest.raises(NoirMalformedOutput, match="did not return JSON"):
            generate_aggregated_proof(
                [DUMMY_HASH], DUMMY_SECRET, DUMMY_SECRET
            )

    @mock.patch("noir.subprocess.run")
    def test_success_returns_proof(self, mock_run):
        proof = {"aggregated_proof": "0xdef"}
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(proof) + "\n", stderr=""
        )

        result = generate_aggregated_proof(
            [DUMMY_HASH], DUMMY_SECRET, DUMMY_SECRET
        )
        assert result == proof
