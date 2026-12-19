# Contributing to Agience Prism (Python)

## Build and test

No keys or services are needed. [CLAUDE.md](CLAUDE.md) is the brief for a contributor's agent, with
where the design lives.

```bash
pip install -e '.[trust,host,server,cli,vector,bridge]' pytest
python -m pytest -q
```

## Contributing

Fork, branch from `main`, sign off every commit (`git commit -s`) to certify the
[DCO](https://developercertificate.org/), open a PR. Commit format: `fix:` · `feat(scope):` ·
`docs:` · `test:` · `chore:`.

By contributing you agree your contribution is Apache-2.0 (per section 5), including its
section 3 patent grant.

Licensed under Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
