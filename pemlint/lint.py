# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""The PEM structure scanner for pemlint."""

import base64
import binascii
import re

KNOWN_LABELS = frozenset(
    [
        "CERTIFICATE",
        "TRUSTED CERTIFICATE",
        "X509 CRL",
        "CERTIFICATE REQUEST",
        "NEW CERTIFICATE REQUEST",
        "PKCS7",
        "CMS",
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PUBLIC KEY",
        "RSA PRIVATE KEY",
        "RSA PUBLIC KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "DH PARAMETERS",
        "EC PARAMETERS",
        "OPENSSH PRIVATE KEY",
    ]
)

BEGIN_RE = re.compile(r"^-----BEGIN (.+)-----$")
END_RE = re.compile(r"^-----END (.+)-----$")


def _body_text(body_lines):
    return "".join(line.strip() for _, line in body_lines)


def scan_text(text):
    """Scan PEM text and return (summary, issues).

    summary holds block_count, label_counts, error_count, and warning_count.
    issues is a list of {line, severity, code, message} dicts.
    """
    issues = []
    label_counts = {}
    block_count = 0
    inside = False
    begin_line = 0
    begin_label = ""
    body_lines = []
    seen_marker = False

    lines = text.splitlines()

    for index, raw in enumerate(lines):
        line_no = index + 1
        begin_match = BEGIN_RE.match(raw)
        end_match = END_RE.match(raw)

        if begin_match:
            seen_marker = True
            label = begin_match.group(1)
            if inside:
                issues.append(
                    {
                        "line": begin_line,
                        "severity": "error",
                        "code": "unmatched-begin",
                        "message": (
                            "block opened with BEGIN {0} on line {1} has no "
                            "matching END".format(begin_label, begin_line)
                        ),
                    }
                )
            if label not in KNOWN_LABELS:
                issues.append(
                    {
                        "line": line_no,
                        "severity": "warning",
                        "code": "unknown-label",
                        "message": (
                            "label {0} is not in the known PEM label "
                            "set".format(label)
                        ),
                    }
                )
            inside = True
            begin_line = line_no
            begin_label = label
            body_lines = []
        elif end_match:
            seen_marker = True
            label = end_match.group(1)
            if not inside:
                issues.append(
                    {
                        "line": line_no,
                        "severity": "error",
                        "code": "unmatched-end",
                        "message": (
                            "END {0} marker has no open block".format(label)
                        ),
                    }
                )
            else:
                block_count += 1
                label_counts[begin_label] = label_counts.get(begin_label, 0) + 1
                if label != begin_label:
                    issues.append(
                        {
                            "line": line_no,
                            "severity": "error",
                            "code": "label-mismatch",
                            "message": (
                                "block opened with BEGIN {0} on line {1} is "
                                "closed with END {2}".format(
                                    begin_label, begin_line, label
                                )
                            ),
                        }
                    )
                if not body_lines:
                    issues.append(
                        {
                            "line": begin_line,
                            "severity": "error",
                            "code": "empty-block",
                            "message": (
                                "block {0} has no body lines between BEGIN "
                                "and END".format(begin_label)
                            ),
                        }
                    )
                else:
                    try:
                        base64.b64decode(_body_text(body_lines), validate=True)
                    except binascii.Error:
                        issues.append(
                            {
                                "line": body_lines[0][0],
                                "severity": "error",
                                "code": "invalid-base64",
                                "message": (
                                    "body of block {0} is not valid "
                                    "base64".format(begin_label)
                                ),
                            }
                        )
                inside = False
        elif inside:
            body_lines.append((line_no, raw))
        elif raw.strip() != "":
            issues.append(
                {
                    "line": line_no,
                    "severity": "warning",
                    "code": "data-outside-block",
                    "message": (
                        "text outside any PEM block: {0}".format(raw.strip())
                    ),
                }
            )

    if inside:
        issues.append(
            {
                "line": begin_line,
                "severity": "error",
                "code": "unmatched-begin",
                "message": (
                    "block opened with BEGIN {0} on line {1} has no matching "
                    "END".format(begin_label, begin_line)
                ),
            }
        )

    if not seen_marker:
        issues.append(
            {
                "line": 1,
                "severity": "warning",
                "code": "no-blocks",
                "message": "no PEM block found in the file",
            }
        )

    issues.sort(key=lambda item: (item["line"], item["code"]))

    error_count = sum(1 for item in issues if item["severity"] == "error")
    warning_count = sum(1 for item in issues if item["severity"] == "warning")
    summary = {
        "block_count": block_count,
        "label_counts": dict(sorted(label_counts.items())),
        "error_count": error_count,
        "warning_count": warning_count,
    }
    return summary, issues
