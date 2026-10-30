# Brief for a lawyer reviewing the Habitus privacy notices

A technical fact sheet, written from the code on 2026-10-30. It is not legal advice and makes no legal claim; every row says where to verify it. Habitus is a monitoring dashboard: people sign up, install an agent on their own computers, and the agent sends the computer's telemetry to the operator's server.

## 1. Who does what
| Role | Who |
|---|---|
| Operator (decides purposes, holds the server and the admin key) | the owner of the deployment; **not yet named anywhere in the product** |
| Users | people with an account; they choose which of their own devices report |
| Recipients of personal data | the operator; the mail provider if e-mailed resets are switched on (`TELEMETRY_SMTP_*`); the hosting provider. Nothing is sent to analytics, advertising, AI or antivirus services |

## 2. What is stored about a person
| Data | Why | Kept | Where in code | In the sign-up notice? |
|---|---|---|---|---|
| E-mail, scrypt password hash | sign-in | until the account is deleted | `accounts.py` `users` | yes |
| Name, optional phone | tell the administrator whose account it is | until deletion | `users` | yes (v2) |
| Time the notice was accepted, and which version | proof of consent | until deletion | `users.notice_version`, `notice_at` | implied |
| Session id (hashed), cookie `__Host-chronos_sid`, HttpOnly, Secure, SameSite=Strict | stay signed in | 14 days | `sessions` | no (strictly necessary cookie) |
| Recovery codes and device keys (hashed) | account recovery, agent ingest | until used, revoked or deletion | `recovery_codes`, `device_keys` | no |
| **IP address** with each sign-in attempt and with sign-up, login, reset and export events | abuse limits, audit | attempts 30 days, audit log 1 year, **both kept after the account is deleted** | `login_attempts`, `audit_log` | **not before v3 (fixed 2026-10-30)** |
| Telemetry: CPU, memory, disk, network rates, temperatures, process names, connection destinations | the dashboard | 90 days | per-user `telemetry.db` | yes |
| Activity checks (which programs use resources), opt-in per device | the Activity view | 7 days | `activity.py` (own notice, v1) | its own notice |
| Security checks, opt-in per device | the Security view | 24 hours to 30 days, see `docs/PRIVACY.md` | `security.py` (own notice, v3) | its own notice |

Never collected (tests enforce it): window titles, web addresses, file names or contents, keystrokes, screenshots, command lines, passwords. See `docs/PRIVACY.md`.

## 3. What a person can do
| Right | Mechanism | Gap |
|---|---|---|
| Access, portability | Settings, `GET /api/auth/export`: a zip with account details, address logs (added 2026-10-30) and the person's two SQLite files | the telemetry files are SQLite, not a friendly format |
| Erasure | Settings, `DELETE /api/auth/account` with the password: removes the account row, sessions, keys, codes and the person's data folder | address logs remain for their retention period (now disclosed); accounts that adopted the original shared data folder keep it |
| Withdraw consent for activity or security checks | *Turn off* and *Delete my security data* buttons, immediate | none known |
| Rectification | **none**: no screen or endpoint changes name or phone | only delete and sign up again |
| Contact for requests | **none published** | needed before real users |

## 4. Consent flow
Sign-up requires `accept_notice` (the API refuses without it). A new notice version makes people accept again at their next sign-in. The activity and security notices are separate and per device. There is no age check and no terms of service.

## 5. Security measures a lawyer may cite
HTTPS with a Caddy-managed certificate; scrypt password hashes; sessions, codes and keys stored hashed; per-account and per-address lockouts; per-user data folders; closed schemas for what agents may send; audit log of admin actions; CI with a secret scan. Not claimed: an external penetration test, a data-protection impact assessment, a breach-notification procedure.

## 6. Questions for the lawyer
1. Which law applies (for example India's DPDP Act 2023, the GDPR if anyone in the EU signs up), and who is the controller or fiduciary and its contact?
2. Is the legal basis consent, contract or legitimate interest for each row in section 2, in particular the IP-address logs and the process and connection names?
3. Is one year of address logs, kept after account deletion, defensible, or should they be shortened or pseudonymised?
4. Do users need a way to correct name and phone, and a published channel and deadline for data requests?
5. Is an age gate or parental consent needed? Is a terms-of-service page needed?
6. If the agent is installed on computers that other people use (a workplace, a family), who must be told, and what must the notice add?
7. Is a data-processing agreement needed with the mail provider and the hosting provider, and is the hosting location a cross-border transfer?
8. Is a breach-notification procedure and a named contact required before launch?

## 7. Technical changes made while preparing this brief (2026-10-30)
The sign-up notice now says addresses are logged and survive deletion (notice version 3, so everyone accepts again); the export now includes the address logs; e-mailed resets now verify the mail server's certificate (before, the password could be read by anyone able to intercept the connection; `tests/test_smtp_tls.py`). Those were found by checking the notice against the code; the brief above lists what is left.
