# hacking-tools


A small, local-first defensive security toolkit for inspecting application logs and files.
It does not connect to a network or modify the systems it analyzes.

## Features

- **Log analysis:** Summarize authentication failures, HTTP errors, and repeated error messages.
- **Secret detection:** Scan files for likely API keys, private-key headers, passwords, and tokens.
- **Both JSON and text output:** Use the CLI in scripts or read it directly in a terminal.

## Requirements

- Python 3.10 or newer
- No third-party dependencies

## Installation

Run directly from the repository:

```bash
python -m hacking_tools --help
```

For an editable install:

```bash
python -m pip install -e .
hacking-tools --help
```

## Usage

Analyze a local log file:

```bash
python -m hacking_tools analyze-log /var/log/auth.log
```

Limit the report to IP addresses with at least five failed authentication attempts:

```bash
python -m hacking_tools analyze-log /var/log/auth.log --failed-minimum 5
```

Scan a local file or directory for likely secrets:

```bash
python -m hacking_tools scan-secrets .
python -m hacking_tools scan-secrets src --json
```

Directory scans skip hidden directories, virtual environments, build output, Git metadata, binary files,
and files larger than 5 MB by default.

## Testing

```bash
python -m unittest discover -s tests -v
```

## Scope and safety

Use this toolkit only with files and systems you own or are authorized to inspect. Reports are heuristics,
not proof of compromise, and secret detection can produce false positives. Review sensitive output before
sharing it.

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).
