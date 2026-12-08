# frozen-qa-check

Frozen-source QA identifier check for conet-node. For one commit it answers:
do any QA identifiers appear outside the allowed forms below?

Design:

- Reads only committed objects of the requested commit (`git ls-tree -r -z`,
  `git cat-file --batch`). Never reads the working tree or built artifacts.
- Python 3 standard library only. Run with `-I`.
- Identifiers and their sources are in `identifiers.json` (`manifest_version`).
- Rust comments are ignored (not compiled). Strings and code are counted.

## Allowed forms (the only exemptions)

1. Test-only locations: repo-root `tests/` (including this directory),
   `crates/<crate>/tests/`, and `scripts/test_*.py`. The former S7 section of
   `deploy/apt/README.md` has no allowance since manifest 1.4.0 (removed); that
   README is counted in full.
2. Rust gates: `#[cfg(test)]` and `#[cfg(feature = "test-fault")]` on an item,
   statement, block, struct field, enum variant or array element; file-level
   `#![cfg(test)]` or `#![cfg(feature = "test-fault")]` allows the whole file.
3. Form 1: a fn, item or statement whose whole extent is inside the
   `test-fault` gate. Statements outside the gate in the same fn are counted.
4. Form 2: `#[cfg(not(feature = "test-fault"))]` on an empty fn (no statements)
   whose parameter types and return type equal those of the
   `#[cfg(feature = "test-fault")]` fn of the same name in the same file. A
   statement in the no-op body, a signature mismatch or a missing gated
   counterpart is counted. Other `#[cfg(not(...))]` are never gates.
5. Cargo.toml outside `tests/`: `test-fault` under `[features]` for any key
   other than `default`, and anywhere in a `[dev-dependencies]` table (plain or
   target-specific). `test-fault` under `[dependencies]` or any other table is
   counted.
6. Exact allowances (`exact_allowances`): one file path, one identifier, and a
   `max_hits` count. Path and identifier only; no content binding.
7. Named block (`named_blocks`): the definition block of `TEST_INPUT_MARKERS`
   in `scripts/build_deb.py`, located by name and read to its matching bracket.
8. Line allowances (`line_allowances`): one file path, one identifier, one
   exact stripped line text, and a `max_hits` count. The manifest stores the
   expected line text (`line_text`), not a hash value. At run time the checker
   takes sha256 of `line_text` and of the actual stripped line and compares
   them. A changed line stops the allowance and the line is counted again.
   With `requires_gated_twin` (J1239 item 4), the same file must also hold a fn
   of the same name directly under `#[cfg(feature = "test-fault")]` (other
   attributes may sit in between). The checker tests this itself; without the
   gated fn the line is counted.
   With `requires_gated_twin_head` (J1270 item 1), the line must be
   `#[cfg(not(feature = "test-fault"))]`. The item after it must have the same
   declaration head as an item directly under `#[cfg(feature = "test-fault")]`
   in the same file. The head is the text before the first `=`, `{` or `;`
   outside `()` and `[]`, with whitespace removed; other attributes may sit in
   between. Without a matching twin the line is counted. Head-checked entries
   are tried before plain entries with the same line text.

Not allowed (counted): the test-override parameters and their refusal branches
in `crates/si-signer` (`VALUE_FLAGS`, `TEST_HOOK_FLAGS`, `test_hook_flag`);
any other `#[cfg(not(feature = "test-fault"))]` line than rows 16–20; any other
`#[cfg_attr(...)]` form; `injected_read_fault` declarations and calls in
`store.rs` outside the gated-twin rows 13–15 (J1239 item 4).

## Allowance register

Every allowance in the manifest is listed here with its basis (J1212 or J1226),
the location at baseline 45c5ab32, and the binding.

| # | Allowance | Basis | Location (45c5ab32) | Binding |
|---|---|---|---|---|
| 1 | `tests/`, `crates/*/tests/`, `scripts/test_*.py` | CHK1 | — | path |
| 2 | (removed in 1.4.0) S7 section, `deploy/apt/README.md` | CHK1 | 265–285 | none; no allowance |
| 3 | Rust gates `cfg(test)`, `cfg(feature = "test-fault")` | CHK1 | per item | attribute |
| 4 | Form 1: whole item inside the gate | J1212 | — | gate extent |
| 5 | Form 2: empty `cfg(not)` no-op with matching signature | J1212 | `atomic.rs:69–71` | signature equals gated fn |
| 6 | Cargo `test-fault` in non-default `[features]` and `[dev-dependencies]` | J1212 | `conet-node/Cargo.toml:11,46`; `si-signer/Cargo.toml:15,36` | table name |
| 7 | `tools/mixnet/run.sh` `test-fault` ×1 | J1212 | `:32` | path + identifier + max_hits 1 |
| 8 | `tools/mixnet/run.sh` `--insecure-dev-keys` ×1 | J1212 | `:62` | path + identifier + max_hits 1 |
| 9 | `scripts/build_deb.py` `TEST_INPUT_MARKERS` definition block | J1212 | `:40` | name `^TEST_INPUT_MARKERS\s*=`, to matching bracket |
| 10 | `atomic.rs` `fault("before_link");` | J1226 item 2 | `:123` | line text, sha256 compared, max_hits 1 |
| 11 | `atomic.rs` `fault("after_link");` | J1226 item 2 | `:128` | line text, sha256 compared, max_hits 1 |
| 12 | `main.rs` `#[cfg_attr(feature = "test-fault", allow(dead_code))]` (this exact attribute only) | J1226 item 3; J1270 item 2 (max_hits 2 to 3) | `:74`, `:86`; candidate `:131` | line text, sha256 compared, max_hits 3 |
| 13 | `store.rs` `.injected_read_fault(key)` (read path) | J1239 item 4 | `:373` | line text, sha256 compared, max_hits 1, requires gated twin (`:398`) |
| 14 | `store.rs` `self.injected_read_fault(&key)?;` (read path) | J1239 item 4 | `:460` | line text, sha256 compared, max_hits 1, requires gated twin (`:398`) |
| 15 | `store.rs` `fn injected_read_fault(...) -> Result<(), redb::Error> {` (release no-op, body `Ok(())`) | J1239 item 4 | `:414` | line text, sha256 compared, max_hits 1, requires gated twin (`:398`). The `cfg(not)` attribute at `:413` is row 16 |
| 16 | `store.rs` `#[cfg(not(feature = "test-fault"))]` on the release no-op `fn injected_read_fault` | J1270 item 1 (site 2) | candidate `:413` | line text, sha256 compared, max_hits 1, requires gated twin head (`:398`) |
| 17 | `conet-node/src/main.rs` `#[cfg(not(feature = "test-fault"))]` on `const FAIL_CLOSED_TEST_FLAGS` (release) | J1270 item 1 (site 1) | candidate `:162` | line text, sha256 compared, max_hits 1, requires gated twin head (`:160–161`) |
| 18 | `si-signer/src/main.rs` `#[cfg(not(feature = "test-fault"))]` before `if has_unknown_option(...)` | J1270 item 2 (site 4) | candidate `:193` | line text, sha256 compared, max_hits 1, plain (no twin check) |
| 19 | `si-signer/src/main.rs` `#[cfg(not(feature = "test-fault"))]` before `let result = kek::load();` | J1270 item 1 (site 5) | candidate `:210` | line text, sha256 compared, max_hits 1, requires gated twin head (`let result`, `:200–201`) |
| 20 | `si-signer/src/main.rs` `#[cfg(not(feature = "test-fault"))]` before the real system paths `let (home_base, …) = (` | J1270 item 1 (site 6) | candidate `:241` | line text, sha256 compared, max_hits 1, requires gated twin head (`:225–226`) |

Not allowed by any rule: a `#[cfg(not(feature = "test-fault"))]` line that is not
one of rows 16–20, and any copy of the rows' lines beyond their max_hits. The
release no-op in `store.rs` (row 16) is allowed only while its item head matches
the gated twin; the checker counts it for `test-fault` otherwise.

Identifiers added by J1226 item 4 (RP1 finding, candidate EV1): `--evidence-log`
and `evidence.jsonl`. They are counted like other QA identifiers; tests under
`tests/` and `crates/*/tests/` are allowed. Product removal (EV1) is done by
another seat; this manifest only adds the identifiers.

## Structural checks

- D1: `default` in any `Cargo.toml` outside `tests/` containing `test-fault`.
- D2: packaging recipes (`scripts/build_*.py`, `scripts/build[-_]*.sh`,
  `build[-_]*.sh`, `deploy/**/*.sh|py`, `.github/workflows/*.yml`) containing
  `--features` or `test-fault`.

Structural hits are reported as `structural:<rule>`.

## Usage

```
/usr/bin/python3 -I tests/frozen-qa-check/check.py --repo <git-repo> --commit <sha>
```

Exit status: 0 no hits; 1 one or more hits; 2 usage or git error (fail closed).
Output: a header with checker and manifest versions, the full commit, and the
hit count; one `HIT <file>:<line> <identifier>` line per hit (line contents are
never printed); a `RESULT` line.

Negative controls (positive and negative fixtures for every form above):

```
/usr/bin/python3 -I tests/frozen-qa-check/selftest.py
```

Each control builds a throwaway git repository in a tempfile directory and
removes it afterwards.

## Formal freeze: pinned byte binding

A freeze decision uses the checker and manifest from the checker's own commit,
not from a working tree. Take both files from that commit, run them, and record
their sha256 in the receipt:

```
git archive <checker-commit> tests/frozen-qa-check -o <task-dir>/pinned.tar
/usr/bin/tar -xf <task-dir>/pinned.tar -C <task-dir>/pinned
/usr/bin/shasum -a 256 <task-dir>/pinned/tests/frozen-qa-check/check.py <task-dir>/pinned/tests/frozen-qa-check/identifiers.json
/usr/bin/python3 -I <task-dir>/pinned/tests/frozen-qa-check/check.py --repo <repo> --commit <target-commit>
```

`git show <checker-commit>:tests/frozen-qa-check/check.py` (and the same for
`identifiers.json`) is an equivalent way to extract each file. Run only the
extracted copy; do not run `check.py` from the working tree for a freeze.

## Decisions on record

- `tools/mixnet/run.sh` does not move. `.github/workflows/mixnet.yml:46` runs
  `tools/mixnet/run.sh`, so only the exact allowances 7 and 8 apply. Move it
  into `tests/` in a later version, because mixnet.yml references it.
- `tools/webrtc-browser-test` moved to `tests/webrtc-browser-test` (no workflow
  references it; the directory's own relative paths were updated).
- The `atomic.rs` fault points (register rows 10 and 11) and the `cfg_attr`
  attribute (row 12) are allowed only by line text, per J1226. Other call
  sites and other `cfg_attr` forms are counted.
- J1270 (rows 16–20): the four cfg(not) sites that need a twin are bound by
  line text, count and the head check. Site 4 (row 18) is a plain line
  allowance as J1270 item 2 sets it. It binds line text and count only, so if
  its site were removed and an identical line added elsewhere in the same file,
  the count would not change and the checker could not tell them apart. This is
  the same limit as rows 10–12.

## Maintenance

Add or change an entry in `identifiers.json` in the same commit that introduces
a new QA code type. Do not rename, split or move identifiers to pass the check.
Every new allowance needs a register row in this file with its basis, location
and binding.
