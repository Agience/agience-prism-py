# Agent brief: agience-prism (Python)

Read this before changing anything here. [CONTRIBUTING.md](CONTRIBUTING.md) is the same guide for
people.

## What this repository is

Prism is the Agience developer SDK for Python (distribution `agience-prism`, import name `prism`):
the capability vocabulary, the canonical JSON encoder, signing and verifying, and the scaffolds for
an MCP server and a host. The base install has no dependencies; each extra adds one part.
[README.md](README.md) shows how to use it.

## Run the tests

No keys, accounts or services are needed.

```bash
python -m venv .venv && . .venv/bin/activate    # Windows: py -m venv .venv; .venv\Scripts\activate
pip install -e '.[trust,host,server,cli,vector,bridge]' pytest
python -m pytest -q
```

A test whose extra is not installed skips. One test checks that a capability has a single home
across Agience's packages; it reads `agience-mantle` and `agience-crystal` when they are installed
beside it.

## Where the design lives

The specification is in [agience-pharos](https://github.com/Agience/agience-pharos):

- `features/prism-protocol.md`: the protocol this SDK speaks.
- `features/transport-bound-auth.md`: how a caller proves who it is.
- `design/architecture.md` and `design/components.md`: what each part of Agience is for.

A change that disagrees with the design changes the design document in the same pull request, or
says why the design is wrong.

## Rules for a change

- A fix comes with a test that fails before it and passes after.
- Prefer removing or generalizing the code that failed over adding a special case for one input.
- The base install stays dependency-free: a module outside an extra imports only the standard
  library.
- Docstrings and comments say what the code does now, not how it got there.
- Plain language and short sentences, in code, docs and commit messages.
- No secrets, keys, tokens, email addresses, host names or personal data in code, tests, fixtures
  or logs. Tests use generated keys and made-up names.
- Sign off each commit (`git commit -s`) for the [DCO](https://developercertificate.org/).
