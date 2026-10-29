# Ransomware and destructive-activity indicators

Habitus does **not** detect ransomware. It watches how many files change, in how many folders and in what way, and reports *indicators* with the evidence and a confidence level, never a verdict. By the time a lot of files have changed, some damage may already have happened. It blocks nothing.

## What is measured

A folder watcher (Windows `ReadDirectoryChangesW`, with a polling fallback on other systems) runs only after the person pressed *Allow*, on `Documents`, `Desktop`, `Pictures`, `Downloads`, `Videos` and `Music` of the signed-in user (configurable in `~/.telemetry-agent/file_watch.json`; `node_modules`, `.git`, build folders and `appdata` are excluded by default because bulk changes there are routine). Every 10 seconds it closes a window and sends **counts only**:

created, modified, deleted and renamed files; how many distinct folders were touched; how often each *file extension* appeared among new or renamed files; how many renames kept the old name and appended an extension (`report.docx` to `report.docx.locked`); how many new files have a name that looks like a ransom note; how many program files changed; how many changes were inside backup or recovery locations; and whether Windows dropped events because there were too many.

It never sends a file name, folder name, path, ransom-note text or file content. Name matching (for notes, backups, executables) happens in memory on the laptop; only the number leaves.

For a burst of activity it also reports the few programs that wrote the most data **anywhere on the laptop** at that moment. Windows does not say which program changed which file, so this list is an **estimate** and can name an innocent program (measured: during a synthetic burst it named `claude.exe` and `svchost.exe`). The dashboard says so next to the list, and the response agent refuses to end a program whose signature cannot be checked inside Windows or Program Files.

## How it is judged

The server scores the newest 60 seconds against the fixed thresholds in `src/telemetry/ransomware_catalog.yaml` (the same numbers are shown read-only on the *Configuration* tab):

| Signal | Threshold in 60 s | Points |
|---|---|---|
| heavy changes | 300 | +2 (+1 more at 1,500) |
| many folders touched | 15 | +1 |
| mass rename | 100 and 30 % of all changes | +2 |
| one unfamiliar extension on many files | 40 | +3 |
| old name kept, extension appended | 25 | +3 |
| ransom-note-like new files | 3 | +3 |
| mass delete | 200 | +1 |
| backup or recovery location touched | 5 | +2 |
| program files changed | 20 | +1 |
| operating system dropped events | any | +2 |
| main writer runs from Temp/Downloads or has an invalid signature | 70 % of bytes written | +2 (unsigned: +1) |
| almost all new files, common extensions, no rename (unzip, install, download) | | -2 |
| a signed program in Program Files/Windows did the writing | | -1 |

Evidence score 3 is *low* confidence (shown, never pops up), 5 is *medium* (severity high), 8 is *high* (severity critical). Two numbers are always shown separately: **severity** (how bad if real) and **confidence** (how sure it is real). The dampers only apply when none of the strong signals (unfamiliar extension, appended extension, note files, backup touch) is present, so an attack cannot hide behind a big download.

## What it is deliberately quiet about

An unzip of a large archive, a photo import, a build, a git checkout, a backup tool catching up and an editor re-saving many documents all change many files. The scorer's dampers and its strong-signal rule exist for these, and `tests/test_ransomware.py` covers each of them.

## Measured results

| Where | Scenario | Result |
|---|---|---|
| Real Windows 11 laptop, event-driven watcher (`tools/ransomware_synthetic_test.py`) | 600 photos unpacked into 40 folders | low confidence, no alert |
| same | 300 documents saved again | nothing |
| same | 300 documents rewritten and renamed to `*.docx.locked` with a ransom-note-like file in every folder | **high** confidence (signals: heavy changes, mass rename, unfamiliar extension, appended extension, note files) |
| Real laptop, full pipeline through a throw-away server (sampler to dashboard views) | 40 s of benign file creation and edits | no incident |
| same | 70 s of write-and-rename to `.docx.locked` | one incident: *Possible ransomware activity*, severity critical, confidence high |
| Linux (polling watcher) | same lock-style burst | incident, severity high, confidence medium (polling cannot see renames, it sees a delete plus a create) |

These use plain-text files in a temporary folder. Nothing is encrypted, nothing outside the temporary folder is read or changed, and the folder is deleted afterwards. They show the detection logic works on synthetic activity; they say nothing about real malware, which can be slower, quieter or smarter.

## Run the self-test yourself

```
python tools/ransomware_synthetic_test.py
```

It needs no server and no consent, prints PASS or FAIL per scenario and exits 0 only if all three behave. `--keep` leaves the temporary folder for inspection.

## Known limits

- Slow, low-volume encryption (a few files a minute) stays under every threshold. Only the thresholds in the catalog define "unusual".
- Files outside the watched folders (other drives, `appdata`, excluded build folders) are not seen.
- A program that finishes within a few seconds can be missed by the process lists, though the file counts still show it.
- The event-driven watcher can lose events under a flood; the *overflow* flag records that, and it counts as evidence, not as an all-clear.
- Controlled folder access (Windows' own ransomware protection) is reported on the *Posture* tab; it is off by default and Habitus does not turn it on.
