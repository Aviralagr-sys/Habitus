# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting for this repository (the **Security** tab, then **Report a vulnerability**), or contact the repository owner directly. Include what you found, how to reproduce it, and which version or commit you tested.

## What to expect

You will get an acknowledgement, then a plain-language answer on whether the report is a confirmed defect, and a fix with a regression test where one is needed. Confirmed defects are recorded in [docs/PREDEPLOY_HARDENING.md](docs/PREDEPLOY_HARDENING.md) (the release-blocker register) once fixed.

## Scope and known limits

- The latest commit on the default branch is the supported version.
- [docs/LIMITATIONS_AND_HARDENING.md](docs/LIMITATIONS_AND_HARDENING.md) and the register in `docs/PREDEPLOY_HARDENING.md` list known limits and accepted risks; reports that restate them are still welcome, but they are already tracked.
- Habitus is an early-warning aid, not antivirus. A missed detection is a limit to report, not an emergency; a way to read another user's data, bypass sign-in, or make the server open files or run commands is a vulnerability.
- Keep real keys, tokens and personal data out of reports.
