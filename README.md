<!--
Author: RawNuke
Copyright (c) 2026 RawNuke. All rights reserved.
-->
# pemlint

pemlint checks the structure of a PEM file. It reads the file line by line.
It verifies that every BEGIN marker has a matching END marker with the same
label. It verifies that every block body decodes as base64. It verifies that
no block is empty.

The tool does not verify the cryptographic content. It does not parse the
DER data. It does not check a signature. It does not check an expiry date.
It only checks the text structure and the base64.

The tool uses the Python standard library only. It never makes a network
request. It never writes a file.

## Install

There is no third-party dependency. Run the tool from the workspace with
this command:

```
python3 -m pemlint [OPTIONS] [FILE]
```

## Usage

`FILE` is a PEM file. If you omit `FILE` or set it to `-`, the tool reads
from standard input.

| Option | Meaning |
| --- | --- |
| `--strict` | Treat warnings as errors. Any warning changes the exit code to 1. |
| `--format text` | Print one issue per line. This is the default. |
| `--format json` | Print one deterministic JSON object. |
| `-h`, `--help` | Print usage, the rule codes, and the exit codes. Exit 0. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No errors. Warnings are allowed without `--strict`. |
| 1 | At least one error. With `--strict`, at least one warning. |
| 2 | Usage error or input error. The file does not exist or cannot be read. |

### Example

```
$ python3 -m pemlint server.pem
line 3: error: label-mismatch: block opened with BEGIN CERTIFICATE on line 1 is closed with END PRIVATE KEY
```

With no errors (and no warnings under `--strict`), the tool prints this line
and exits 0:

```
OK: the PEM file is valid
```

## The block model

A BEGIN marker is a line that matches `-----BEGIN <label>-----`. An END
marker matches `-----END <label>-----`. `<label>` is the text between the
dashes.

The body of a block is every line strictly between its BEGIN and its END.
To check the base64, the tool strips the whitespace from the body lines,
concatenates them, and decodes the result with `base64.b64decode(data,
validate=True)`. A `binascii.Error` means the base64 is invalid.

## Rule codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `unmatched-begin` | error | A BEGIN block has no matching END. Another BEGIN or the end of the file interrupts it. |
| `unmatched-end` | error | An END marker appears with no open block. |
| `label-mismatch` | error | A block ends with a label that differs from its BEGIN label. |
| `empty-block` | error | A block has no body lines between BEGIN and END. |
| `invalid-base64` | error | The body of a block does not decode as base64. |
| `unknown-label` | warning | The block label is not in the known label set. RFC 7468 allows labels beyond the common set. |
| `data-outside-block` | warning | A non-blank line is not a marker and is not inside a block. |
| `no-blocks` | warning | The file has no PEM marker at all. |

Each issue carries the 1-based line number of the marker or the offending
line. The `no-blocks` issue uses line 1. The issues list is sorted by line
and then by code.

## Known labels

The tool knows these labels:

```
CERTIFICATE
TRUSTED CERTIFICATE
X509 CRL
CERTIFICATE REQUEST
NEW CERTIFICATE REQUEST
PKCS7
CMS
PRIVATE KEY
ENCRYPTED PRIVATE KEY
PUBLIC KEY
RSA PRIVATE KEY
RSA PUBLIC KEY
EC PRIVATE KEY
DSA PRIVATE KEY
DH PARAMETERS
EC PARAMETERS
OPENSSH PRIVATE KEY
```

A block with another label reports `unknown-label`. It is a warning, not an
error.

## JSON output

`--format json` prints one object with these keys:

- `summary`: `block_count`, `label_counts`, `error_count`, `warning_count`.
- `issues`: a list of `line`, `severity`, `code`, `message`.

`label_counts` maps each label to the number of completed blocks that used
it. A completed block is a block with both markers. The JSON output is
deterministic. The key order is fixed.

## Limitations

- The tool checks the text structure and the base64 of each block.
- The tool does not parse the DER content.
- The tool does not verify a signature, an expiry date, or a key match.
- The tool does not decrypt an `ENCRYPTED PRIVATE KEY` or an `OPENSSH
  PRIVATE KEY`. It only checks the structure and the base64.
- The tool only reports. It never edits or rewrites the PEM file.

## Development

Run the test suite with this command:

```
python3 -m pytest
```

## License

MIT. See the `LICENSE` file.
