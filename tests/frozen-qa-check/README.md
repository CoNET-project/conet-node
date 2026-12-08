# frozen-qa-check

Frozen-source QA identifier check for conet-node. It answers one question for a
given commit: do any QA identifiers appear outside the allowed locations?

Design:

- Reads only committed objects of the requested commit (`git ls-tree`,
  `git cat-file --batch`). Never reads the working tree or built artifacts.
- Python 3 standard library only. Run with `-I`.
- Identifiers and their sources are in `identifiers.json` (`manifest_version`).
- Rust comments are ignored (not compiled). Strings and code are counted.
- A hit is any identifier match outside: `tests/`, `crates/<crate>/tests/`,
  `scripts/test_*.py`, the S7 section of `deploy/apt/README.md`, and Rust items
  or blocks gated by `#[cfg(test)]` or `#[cfg(feature = "test-fault")]`.
- Structural checks: no `default` feature containing `test-fault` in any
  `Cargo.toml` outside `tests/`; packaging recipes contain neither `--features`
  nor `test-fault`.

Usage:

```
/usr/bin/python3 -I tests/frozen-qa-check/check.py --repo <git-repo> --commit <sha>
```

Exit status: 0 no hits; 1 one or more hits; 2 usage or git error (fail closed).
Output: a header with checker and manifest versions, the commit, and the hit
count; one `HIT <file>:<line> <identifier>` line per hit (contents are never
printed); a `RESULT` line.

Negative controls:

```
/usr/bin/python3 -I tests/frozen-qa-check/selftest.py
```

Each control builds a throwaway git repository in a tempfile directory and
removes it afterwards.

Maintenance: add or change an entry in `identifiers.json` in the same commit
that introduces a new QA code type. Do not rename, split or move identifiers to
pass the check.
