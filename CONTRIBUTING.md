# Contributing

Thank you for helping improve HTTP Status Mapper. Contributions should preserve the tool's authorization-first, conservative scanning behavior.

## Before opening a pull request

1. Discuss substantial behavior changes in an issue first.
2. Use Python 3.10 or newer and keep runtime dependencies minimal.
3. Add or update tests for behavior changes. Tests must use local mock servers or fixtures and must not scan external websites.
4. Run the complete test, lint, and formatting checks:

   ```bash
   python -m pip install -r requirements-dev.txt
   python -m pytest
   python -m ruff check .
   python -m ruff format --check .
   python examples/benchmark_local.py --urls 25 --concurrency 5 --per-host-concurrency 5
   ```

5. Update `README.md` and `CHANGELOG.md` when changing user-visible options, defaults, output fields, or safety behavior.

## Pull request expectations

- Keep changes focused and explain the user impact, security considerations, and test coverage.
- Never add real credentials, customer URLs, private response data, or generated scan output.
- Do not add code that evades authentication, access controls, rate limits, or anti-bot protections.
- Preserve TLS verification by default and ensure sensitive URL/header values are excluded from output and logs.
- New dependencies require a clear justification and updates to both dependency files and CI.

The project is licensed under the MIT License. By contributing, you agree that your contributions are provided under that license.
