# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""Test suite for pemlint. Every brief acceptance test becomes a test here."""

import json
import os
import subprocess
import sys

WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(args, stdin_text=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = WORKSPACE
    return subprocess.run(
        [sys.executable, "-m", "pemlint"] + args,
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
    )


def codes(proc):
    return [issue["code"] for issue in json.loads(proc.stdout)["issues"]]


def issues(proc):
    return json.loads(proc.stdout)["issues"]


def test_valid_single_block():
    text = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
    proc = run_cli([], stdin_text=text)
    assert proc.returncode == 0
    assert "OK: the PEM file is valid" in proc.stdout
    assert "line " not in proc.stdout


def test_valid_concatenated_blocks():
    text = (
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 0
    summary = json.loads(proc.stdout)["summary"]
    assert summary["block_count"] == 2
    assert summary["error_count"] == 0
    assert summary["warning_count"] == 0
    assert summary["label_counts"] == {"CERTIFICATE": 2}


def test_unmatched_begin():
    text = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n"
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert codes(proc) == ["unmatched-begin"]
    assert issues(proc)[0]["line"] == 1


def test_unmatched_end():
    text = "-----END CERTIFICATE-----\n"
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert codes(proc) == ["unmatched-end"]
    assert issues(proc)[0]["line"] == 1


def test_label_mismatch():
    text = (
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END PRIVATE KEY-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert "label-mismatch" in codes(proc)


def test_empty_block():
    text = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert "empty-block" in codes(proc)


def test_invalid_base64():
    text = (
        "-----BEGIN CERTIFICATE-----\nnot base64 %%%\n"
        "-----END CERTIFICATE-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert "invalid-base64" in codes(proc)


def test_unknown_label_without_strict():
    text = (
        "-----BEGIN FOO BAR-----\naGVsbG8=\n-----END FOO BAR-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 0
    assert codes(proc) == ["unknown-label"]


def test_unknown_label_with_strict():
    text = (
        "-----BEGIN FOO BAR-----\naGVsbG8=\n-----END FOO BAR-----\n"
    )
    proc = run_cli(["--strict", "--format", "json"], stdin_text=text)
    assert proc.returncode == 1
    assert codes(proc) == ["unknown-label"]


def test_data_outside_block():
    text = (
        "subject=CN=example\n"
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 0
    assert "data-outside-block" in codes(proc)


def test_no_blocks():
    text = "just plain text\nno markers here\n"
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 0
    assert "no-blocks" in codes(proc)
    assert issues(proc)[0]["line"] == 1


def test_json_shape_and_stdin():
    text = (
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
    )
    proc = run_cli(["--format", "json"], stdin_text=text)
    assert proc.returncode == 0
    result = json.loads(proc.stdout)
    assert list(result.keys()) == ["summary", "issues"]
    summary = result["summary"]
    assert list(summary.keys()) == [
        "block_count",
        "label_counts",
        "error_count",
        "warning_count",
    ]
    assert summary["block_count"] == 2
    assert summary["label_counts"] == {"CERTIFICATE": 2}
    lines = [issue["line"] for issue in result["issues"]]
    assert lines == sorted(lines)


def test_file_not_found():
    missing = os.path.join(WORKSPACE, "no-such-file.pem")
    proc = run_cli([missing])
    assert proc.returncode == 2
    assert "no-such-file.pem" in proc.stderr


def test_help():
    proc = run_cli(["--help"])
    assert proc.returncode == 0
    assert "unmatched-begin" in proc.stdout
    assert "unknown-label" in proc.stdout
    assert "exit code" in proc.stdout


def test_golden_mixed_text_output():
    text = (
        "junk line\n"
        "-----BEGIN FOO BAR-----\n"
        "not base64 %%%\n"
        "-----END PRIVATE KEY-----\n"
        "-----END CERTIFICATE-----\n"
    )
    proc = run_cli([], stdin_text=text)
    assert proc.returncode == 1
    expected = (
        "line 1: warning: data-outside-block: text outside any PEM block: "
        "junk line\n"
        "line 2: warning: unknown-label: label FOO BAR is not in the known "
        "PEM label set\n"
        "line 3: error: invalid-base64: body of block FOO BAR is not valid "
        "base64\n"
        "line 4: error: label-mismatch: block opened with BEGIN FOO BAR on "
        "line 2 is closed with END PRIVATE KEY\n"
        "line 5: error: unmatched-end: END CERTIFICATE marker has no open "
        "block\n"
    )
    assert proc.stdout == expected


def test_golden_empty_block_json():
    text = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
    proc = run_cli(["--format", "json"], stdin_text=text)
    result = json.loads(proc.stdout)
    assert result["summary"] == {
        "block_count": 1,
        "label_counts": {"CERTIFICATE": 1},
        "error_count": 1,
        "warning_count": 0,
    }
    issue = result["issues"][0]
    assert issue == {
        "line": 1,
        "severity": "error",
        "code": "empty-block",
        "message": "block CERTIFICATE has no body lines between BEGIN and END",
    }
    assert list(issue.keys()) == ["line", "severity", "code", "message"]
