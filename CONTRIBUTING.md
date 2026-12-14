# Contributing

Bug reports, synthetic test cases, and focused pull requests are welcome.

## Rules

- **Zero runtime dependencies:** Keep Cirrus runnable under `python -I` using only the Python 3.11+ standard library.
- **Synthetic fixtures only:** Never include real domains, live captures, cookies, or third-party data in issues, PRs, or tests. Use `*.example.test` and `127.0.0.1`.
- **Verify locally before opening a PR:**

```bash
python -I -m unittest discover -s tests -t .
python -I -m cirrus audit --capture-dir examples/synthetic-checkout --out /tmp/surface.json --sarif /tmp/surface.sarif
```

Open an issue first before submitting large feature changes.
