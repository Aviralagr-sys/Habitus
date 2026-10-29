# Response policy: what Habitus may do, and who decides

There is **no remote shell, no free-form command and no file or path field** anywhere in the response system. A response is one of a short, fixed list of actions, each with a typed target the server validates. Every step is written to the audit log and to the incident's history.

## The actions

| Action | Kind | Default | What happens | Rollback |
|---|---|---|---|---|
| Notify | automatic, safe | on | desktop alert for a high or critical finding, or an incident no single finding announced | nothing to undo |
| Create an incident | automatic, safe | on | `incidents.py` groups the signals; nothing on the laptop changes | close or mark it false-positive |
| Preserve evidence | automatic, safe | **on** (`auto_preserve_evidence`; can be turned off) | when a high or critical incident opens or gets worse, an **insert-only, SHA-256-sealed copy** of its evidence is stored on the server | stored data can be deleted with *Delete my security data* |
| End a program | sensitive | **off** per device | the sampler ends running copies of **one** program name | cannot be undone; the proposal says so and what to do instead (start it again, nothing on disk changed) |
| Start a Defender quick scan | sensitive | **off** per device | the sampler starts `MpCmdRun.exe -Scan -ScanType 1` | a scan changes nothing on disk |
| Guided manual steps | manual | on | steps shown with the incident (disconnect from the network, restore from an offline backup, ...); the person ticks them off and each tick is audited | not applicable |

## How a sensitive action runs

1. **Policy.** The signed-in user turns the action on for that device (*Response* tab). Until then a proposal is refused with 403.
2. **Proposal.** A user (not a device key) proposes the action, optionally tied to an incident. At most 3 may be pending per device; more is 429. A proposal that is not run within **15 minutes** expires.
3. **Typed approval.** Approval requires typing the action name back (`terminate_process`, `defender_scan`). A device key can never approve; neither can another user (404).
4. **Fetch.** The device's own sampler polls every 15 s. The server re-checks that the person's consent is still on **and** the policy is still on, then hands the task over **once**. A task not completed within 5 minutes of dispatch is marked failed.
5. **Execute.** The sampler runs it under the rules below and reports `ok`, an outcome word and a count. The result is final: a second report is refused (409).
6. **Audit.** Proposed, approved, declined, dispatched, completed or failed, and expired are each recorded with time and actor.

## What "end a program" will never do

- It will not touch these Windows and security programs: `system`, `registry`, `smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `svchost`, `dwm`, `explorer`, `fontdrvhost`, `sihost`, `taskhostw`, `audiodg`, `memcompression`, `msmpeng`, `nissrv`, `securityhealthservice`, `python`, `pythonw`, `powershell`, `pwsh`, `cmd`, `conhost`, `wmiprvse`, `spoolsv`, `taskmgr`, `ctfmon`, `searchindexer`, `runtimebroker`. (`python` and `pythonw` are protected because the sampler is one.)
- It will not end a program that is signed, or whose signature **cannot be checked**, when it runs from Windows or Program Files. (The writer lists are an estimate and can name an innocent program; this rule is what makes that safe.)
- It will not end the sampler itself.
- It will not end a program whose folder class or signature no longer matches what the finding recorded (`refused_mismatch`): the name alone is not enough.
- It ends at most 5 copies of the program, and inspects each one first; a process it cannot inspect is left alone.

## Evidence

Evidence is a JSON copy of the incident's numbers and enums (counts, rule names, severities, process *names*, times). It contains no paths, command lines, file names or contents because the sampler never collects them. Each row stores its SHA-256; reading it recomputes the hash and reports `intact: true/false`. Rows are insert-only; the only removal is the person deleting their own security data.

## What is deliberately not here

Quarantining or deleting files, blocking network connections, changing firewall rules, resetting passwords, isolating the laptop and running arbitrary commands are **not** implemented. Each would need its own policy, confirmation and rollback story, and a wrong guess about an innocent program is costly. They are listed here so nobody assumes otherwise.

## Tests

`tests/test_response.py` (policy defaults, one-shot fetch, typed confirmation, expiry, limits, refusals, evidence integrity, no free text), `tests/test_multiuser_response.py` (another user and a device key cannot approve, fetch or read), and `tests/test_hardening_security.py` (`test_responses_never_accept_commands_paths_or_unknown_actions_over_http`, queue and dispatch limits, an agent cannot report results for tasks it was never given).
