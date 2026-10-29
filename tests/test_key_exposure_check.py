"""tools/key_exposure_check.py: finds a committed key in history and in working files, says whether it is still the current key,
and never prints it (or any piece of it)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "key_exposure_check.py"
OLD = "Qz7" + "Rk2mVx9LpW4nTb8YcHd5JfGs3AeUo1"                 # synthetic, assembled so this file is not itself a hit
NEW = "Mn4" + "Tt9PqXz6WcVb2LkRy8HgFd3SaJe5Uo"


def git(cwd, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True, capture_output=True)


def run(cwd, *a):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "TELEMETRY_AGENT_DIR": str(cwd / "no-agent-dir")}
    return subprocess.run([sys.executable, str(TOOL), "--root", str(cwd), *a], capture_output=True, text=True, encoding="utf-8", env=env)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "page.js").write_text(f"fetch(u, {{ headers: {{ 'X-API-Key': '{OLD}' }} }})\n")
    git(tmp_path, "add", "."); git(tmp_path, "commit", "-qm", "add")
    (tmp_path / "page.js").write_text("fetch(u)\n")
    git(tmp_path, "commit", "-qam", "remove")
    (tmp_path / "server_data").mkdir()
    return tmp_path


def test_an_old_key_in_history_is_reported_as_not_current_and_never_printed(repo):
    (repo / "server_data" / "api_key.txt").write_text(NEW)
    r = run(repo)
    assert r.returncode == 1, r.stdout
    assert "not current" in r.stdout and "added" in r.stdout and "removed" in r.stdout and "page.js" in r.stdout
    assert OLD not in r.stdout and OLD[:6] not in r.stdout and NEW not in r.stdout and NEW[:6] not in r.stdout


def test_a_key_that_is_still_the_content_of_a_live_key_file_is_flagged_current(repo):
    (repo / "server_data" / "api_key.txt").write_text(OLD)
    r = run(repo)
    assert r.returncode == 2 and "CURRENT KEY IS EXPOSED" in r.stdout and "server_data/api_key.txt" in r.stdout
    assert OLD not in r.stdout


def test_a_key_copied_into_an_ignored_working_file_is_found(repo):
    (repo / "server_data" / "api_key.txt").write_text(NEW)
    (repo / "server_data" / "run_agent.ps1").write_text(f"telemetry-agent --key {OLD}\n")
    out = repo / "out.json"
    r = run(repo, "--json", str(out))
    assert "server_data/run_agent.ps1" in r.stdout
    assert OLD not in out.read_text() and OLD not in r.stdout


def test_a_clean_repository_reports_nothing(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "a.py").write_text('import os\nKEY = os.environ.get("KEY", "")\n')
    git(tmp_path, "add", "."); git(tmp_path, "commit", "-qm", "ok")
    assert run(tmp_path).returncode == 0


def test_a_deleted_file_is_named_by_its_own_path_not_by_the_previous_file_in_the_commit(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "a.txt").write_text("hello\n")
    (tmp_path / "old.html").write_text(f"var k = 'X-API-Key: x'; headers = {{'X-API-Key': '{OLD}'}}\n")
    git(tmp_path, "add", "."); git(tmp_path, "commit", "-qm", "add")
    (tmp_path / "a.txt").write_text("changed\n")
    (tmp_path / "old.html").unlink()
    git(tmp_path, "add", "-A"); git(tmp_path, "commit", "-qm", "delete")
    r = run(tmp_path)
    assert "old.html (removed)" in r.stdout and "a.txt" not in r.stdout
