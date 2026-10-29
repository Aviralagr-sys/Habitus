"""tools/secret_scan.py finds secrets that were committed and later deleted, never prints them whole, and ignores placeholders."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCAN = Path(__file__).resolve().parents[1] / "tools" / "secret_scan.py"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"                       # synthetic, assembled so this file is not itself a hit
FAKE_PEER = "peer_" + "Zx9QwErTyUiOpAsDfGhJkLzXcVbNm123"


def git(cwd, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True, capture_output=True)


def scan(cwd, *a):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}               # the scanner prints "…"; decode it the same way on Windows
    return subprocess.run([sys.executable, str(SCAN), "--root", str(cwd), *a], capture_output=True, text=True, encoding="utf-8", env=env)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text(f'KEY = "{FAKE_AWS}"\nTOKEN = "{FAKE_PEER}"\nPASSWORD = "changeme-changeme-123"\nname = "ordinary"\n')
    (tmp_path / ".env").write_text("X=1\n")
    git(tmp_path, "add", "."); git(tmp_path, "commit", "-qm", "oops")
    (tmp_path / "app.py").write_text('import os\nKEY = os.environ["KEY"]\n')
    git(tmp_path, "rm", "-q", "--cached", ".env"); git(tmp_path, "commit", "-qam", "remove")
    return tmp_path


def test_a_secret_deleted_in_a_later_commit_is_still_found_in_history_and_never_printed_whole(repo):
    r = scan(repo)
    assert r.returncode == 1, r.stdout
    assert "aws_access_key" in r.stdout and "project_peer_key" in r.stdout and "forbidden_file_name" in r.stdout
    assert FAKE_AWS not in r.stdout and FAKE_PEER not in r.stdout and "fp=" in r.stdout
    assert FAKE_AWS[:6] not in r.stdout and FAKE_PEER[:10] not in r.stdout       # not even the start of a value
    assert "changeme" not in r.stdout                               # placeholders are not reported


def test_the_tree_only_mode_sees_only_what_is_there_now(repo):
    assert scan(repo, "--no-history").returncode == 0               # the secrets exist only in history


def test_a_clean_repository_passes(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "a.py").write_text('import os\nKEY = os.environ.get("KEY", "")\n')
    git(tmp_path, "add", "."); git(tmp_path, "commit", "-qm", "ok")
    assert scan(tmp_path).returncode == 0


def test_local_mode_finds_a_key_in_an_untracked_file_but_still_prints_only_a_fingerprint(repo):
    (repo / "notes.txt").write_text('TOKEN = "Qz7Rk2mVx9LpW4nTb8YcHd5JfGs3AeUo1"\n')
    r = scan(repo, "--no-history", "--local")
    assert "LOCAL" in r.stdout and "notes.txt" in r.stdout and "fp=" in r.stdout and "Qz7R" not in r.stdout
    assert r.returncode == 0                                        # report only: local files never fail the run
