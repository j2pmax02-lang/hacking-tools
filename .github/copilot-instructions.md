# Project Instructions

## Repository overview

- This repository is a new, minimal Apache-2.0 project named `hacking-tools`.
- The current source of truth is `README.md`; it is intentionally small and may require expansion as features are added.
- There is no application framework, build system, dependency manifest, or test suite yet.
- Use Python standard-library conventions for a first implementation unless the user and project requirements justify another language.

## Working in this repository

- Read `README.md` before changing project documentation.
- Make small, complete changes and preserve the Apache-2.0 license and repository name.
- Keep new source, tests, and documentation organized predictably:
  - Put implementation code in `src/` once the project grows beyond a single script.
  - Put tests in `tests/` and mirror the module structure where practical.
  - Put user-facing usage and scope information in `README.md`.
- Use ASCII text in source and documentation unless existing content or requirements clearly call for Unicode.
- Do not commit secrets, credentials, private targets, scan results, or machine-specific configuration.
- Prefer relative Markdown links with `/` separators.

## Security and authorization

- Build defensive, authorized-security tools only. Do not add instructions or capabilities for unauthorized access, stealth, credential theft, malware, persistence, evasion, or destructive actions.
- Require explicit scope for tools that interact with a network or local system:
  - Validate and reject malformed targets.
  - Support documented loopback, local lab, or owned/authorized targets.
  - Default to read-only behavior and avoid destructive changes.
  - Do not add public default target lists or automatic discovery/exploitation.
- Keep collection minimal and provide clear warning, logging, and opt-out behavior for sensitive input or output.
- Do not fabricate findings or claim validation when a tool has not been run.

## Implementation conventions

- Prefer explicit, standard-library APIs over unnecessary dependencies.
- Add a dependency manifest and lockfile before introducing third-party dependencies.
- Define clear CLI behavior for command-line tools:
  - Use `argparse` for Python CLIs.
  - Validate required options before opening network or file resources.
  - Return useful exit codes and write actionable errors to stderr.
- Use descriptive names, type hints, and small functions with a single responsibility.
- Avoid catching broad exceptions without explaining and handling them.
- Use secure defaults for file permissions, temporary files, TLS verification, and output serialization.
- Do not disable certificate verification or authentication by default.

## Testing and validation

- Add focused tests for behavior changes as soon as the project has a test runner.
- Use local fixtures and mock services for network behavior; do not test against real-world or third-party targets.
- Before the project has a build or test command, validate changes by:
  - Running the smallest relevant script or CLI example.
  - Checking syntax with the appropriate language tooling.
  - Reviewing repository status and the final diff.
- If a test/build command is added, document it in `README.md` and keep this file accurate.
- Report commands run and their results clearly. If validation is not possible, state what could not be run.
