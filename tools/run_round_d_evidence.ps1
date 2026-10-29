$ErrorActionPreference = "Continue"

$repo_root = (git rev-parse --show-toplevel).Trim()
$evidence_dir = Join-Path $repo_root "evidence"
if (-not (Test-Path $evidence_dir)) {
    New-Item -ItemType Directory -Path $evidence_dir | Out-Null
}

$red_commits = @(
    @{ Name = "redD1"; Hash = (git log --all --grep="^D1-RED:" --format="%H" -n 1).Trim() },
    @{ Name = "redD2"; Hash = (git log --all --grep="^D2-RED:" --format="%H" -n 1).Trim() },
    @{ Name = "redD3"; Hash = (git log --all --grep="^D3-RED:" --format="%H" -n 1).Trim() },
    @{ Name = "redD4"; Hash = (git log --all --grep="^D4-RED:" --format="%H" -n 1).Trim() },
    @{ Name = "redD5"; Hash = (git log --all --grep="^D5-RED:" --format="%H" -n 1).Trim() },
    @{ Name = "redD6"; Hash = (git log --all --grep="^D6-RED:" --format="%H" -n 1).Trim() }
)

foreach ($entry in $red_commits) {
    $name = $entry.Name
    $hash = $entry.Hash
    Write-Host "Running $name at $hash..."

    $wt_path = Join-Path $repo_root "..\wt_$name"
    if (Test-Path $wt_path) {
        git worktree remove --force $wt_path
    }
    git worktree add --detach $wt_path $hash

    $out_file = Join-Path $evidence_dir "$name.txt"
    $env:PYTHONPATH = (Join-Path $wt_path "src")

    $py_src_path = (Join-Path $wt_path "src").Replace('\', '/')
    $first_line = python -c "import sys; sys.path.insert(0, '$py_src_path'); import telemetry.triage as t; print(f'imported from: {t.__file__}')"
    $first_line | Out-File -FilePath $out_file -Encoding utf8

    Push-Location $wt_path
    python -m pytest -q -o addopts='' acceptance_v6 -rA | Out-File -FilePath $out_file -Append -Encoding utf8
    Pop-Location

    git worktree remove --force $wt_path
}

# Run greenD at HEAD for acceptance_v5 and acceptance_v6
Write-Host "Running greenD at HEAD..."
$green_file = Join-Path $evidence_dir "greenD.txt"
$env:PYTHONPATH = (Join-Path $repo_root "src")
$py_repo_src = (Join-Path $repo_root "src").Replace('\', '/')
$green_first_line = python -c "import sys; sys.path.insert(0, '$py_repo_src'); import telemetry.triage as t; print(f'imported from: {t.__file__}')"
$green_first_line | Out-File -FilePath $green_file -Encoding utf8

Push-Location $repo_root
python -m pytest -q -o addopts='' acceptance_v5 acceptance_v6 -rA | Out-File -FilePath $green_file -Append -Encoding utf8

# Save verify_D.txt
Write-Host "Saving verify_D.txt..."
python tools/verify_triage_freeze.py HEAD | Out-File -FilePath (Join-Path $evidence_dir "verify_D.txt") -Encoding utf8

# Save log_D.txt
Write-Host "Saving log_D.txt..."
git --no-pager log --reverse --format="%h %p %s" 28f0fb9..HEAD | Out-File -FilePath (Join-Path $evidence_dir "log_D.txt") -Encoding utf8

# Save guard_D.txt
Write-Host "Saving guard_D.txt..."
git --no-pager grep -n -I -i -E "[a-z]:\\[\\]?(users|sem 5)" -- src tools acceptance_v6 B3_NOTES.md AMENDMENTS.md | Out-File -FilePath (Join-Path $evidence_dir "guard_D.txt") -Encoding utf8

# Save phase3c_utf8.patch
Write-Host "Saving phase3c_utf8.patch..."
git --no-pager diff af09a0f HEAD -- src tools acceptance_v6 B3_NOTES.md | Out-File -FilePath (Join-Path $repo_root "phase3c_utf8.patch") -Encoding utf8

# Run final default pytest
Write-Host "Running final default pytest..."
python -m pytest -q | Out-File -FilePath (Join-Path $evidence_dir "final_D_default.txt") -Encoding utf8
Pop-Location

Write-Host "D7 evidence collection complete!"
