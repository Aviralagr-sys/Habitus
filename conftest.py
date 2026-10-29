# backups/ and scratch/ keep old copies of the tests; collecting them aborts the run with "import file mismatch".
# (pyproject.toml is hash-frozen, so the ignore lives here.)
collect_ignore_glob = ["backups/*", "scratch/*"]
