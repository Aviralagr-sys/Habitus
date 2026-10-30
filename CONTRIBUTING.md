# Contributing

## Set up and test

```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -e ".[all,dev]" nbformat scikit-learn
python -m pytest -q tests acceptance_v5 acceptance_v6   # the Linux CI set; run `python -m pytest -q` on Windows for everything
cd frontend && npm ci && npm run lint && npm run build
```

The README explains what each test folder holds. CI (`.github/workflows/ci.yml`, copy kept in `ci/github-ci.yml`) runs the same checks on Linux and Windows, scans for committed secrets and builds the Docker image. The two workflow files must stay identical.

## Rules for a change

1. **Every change to behaviour comes with a test.** Fix the cause once, in shared code, and show the test failing without the fix.
2. **Do not weaken a test to make it pass.** If a feature is removed on purpose, remove or update the tests that covered it and say so in the commit message.
3. **Protected files.** The files listed in `acceptance_v5/FROZEN_SHA256.txt` are pinned by hash. Changing one needs an entry in `AMENDMENTS.md` (what, why, old and new hash) and an updated manifest line in the same commit. Check with `python tools/verify_triage_freeze.py HEAD`; it must report `ok=17`.
4. **Privacy limits are tested, not promised.** The agent and samplers must never collect window titles, web addresses, file names or contents, keystrokes, screenshots or command lines. A new field needs the closed schema, the privacy notice (`docs/PRIVACY.md`) and its test updated together.
5. **No secrets in the repository.** Run `python tools/secret_scan.py` before pushing. Keys, `.env` files and `server_data/` are ignored by git on purpose.
6. **Say what you did not check.** Pull requests state what was tested, what was not, and any risk, in plain words.

## Reporting a problem

Bugs and questions: open an issue. Security problems: see [SECURITY.md](SECURITY.md); do not open a public issue.
