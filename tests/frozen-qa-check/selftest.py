#!/usr/bin/env python3
"""Negative controls for check.py.

Builds throwaway git repositories inside one tempfile directory, runs check.py
against each commit, compares the exact hit set, and removes the directory.
Run with: /usr/bin/python3 -I tests/frozen-qa-check/selftest.py
Exit 0 only when every assertion passes.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "check.py")
GIT_BIN = "/usr/bin/git"
GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_TERMINAL_PROMPT": "0",
}


def git(repo, *args):
    proc = subprocess.run(
        [GIT_BIN, "-C", repo] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=GIT_ENV,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError("fixture git step failed: %s" % args[0])
    return proc.stdout.decode("utf-8").strip()


def make_repo(root, name, files):
    repo = os.path.join(root, name)
    os.mkdir(repo)
    git(repo, "init", "-q")
    for rel, text in files.items():
        full = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)
    git(repo, "add", "-A")
    git(
        repo,
        "-c", "user.name=frozen-qa-selftest",
        "-c", "user.email=selftest@invalid.example",
        "-c", "commit.gpgsign=false",
        "commit", "-q", "-m", "fixture",
    )
    return repo, git(repo, "rev-parse", "HEAD")


def run_check(repo, commit):
    proc = subprocess.run(
        [sys.executable, "-I", CHECK, "--repo", repo, "--commit", commit],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    out = proc.stdout.decode("utf-8")
    hits = set()
    header_ok = False
    for line in out.splitlines():
        if line.startswith("frozen-qa-check checker="):
            header_ok = True
        if line.startswith("HIT "):
            _tag, loc, ident = line.split(" ", 2)
            path, line_no = loc.rsplit(":", 1)
            hits.add((path, int(line_no), ident))
    return proc.returncode, hits, header_ok, out


def load_s7_anchor():
    with open(os.path.join(HERE, "identifiers.json"), "rb") as handle:
        manifest = json.loads(handle.read().decode("utf-8"))
    return manifest["s7_sections"][0]["start_line"]


CASES = [
    (
        "unguarded --proc-dir in production source is counted",
        {"crates/demo/src/lib.rs": "pub fn f() -> &'static str {\n    \"--proc-dir\"\n}\n"},
        {("crates/demo/src/lib.rs", 2, "--proc-dir")},
        1,
    ),
    (
        "cfg(feature = \"test-fault\") gated module is not counted",
        {"crates/demo/src/gated.rs": "#[cfg(feature = \"test-fault\")]\nmod hook {\n    pub const P: &str = \"--proc-dir\";\n}\n"},
        set(),
        0,
    ),
    (
        "identifiers in Rust comments are not counted",
        {"crates/demo/src/comment.rs": "// the \"--proc-dir\" flag was removed\n/* block \"--proc-dir\" */\n/// doc \"--proc-dir\"\npub fn ok() {}\n"},
        set(),
        0,
    ),
    (
        "default feature containing test-fault is a structural hit",
        {"crates/demo/Cargo.toml": "[package]\nname = \"demo\"\n\n[features]\ndefault = [\"test-fault\"]\ntest-fault = []\n"},
        {
            ("crates/demo/Cargo.toml", 5, "test-fault"),
            ("crates/demo/Cargo.toml", 6, "test-fault"),
            ("crates/demo/Cargo.toml", 5, "structural:default-features-test-fault"),
        },
        1,
    ),
    (
        "packaging recipe with --features and test-fault is a structural hit",
        {"scripts/build_deb.py": "import subprocess\nsubprocess.run([\"cargo\", \"build\", \"--release\", \"--features\", \"test-fault\"])\n"},
        {
            ("scripts/build_deb.py", 2, "test-fault"),
            ("scripts/build_deb.py", 2, "structural:recipe-features"),
            ("scripts/build_deb.py", 2, "structural:recipe-test-fault"),
        },
        1,
    ),
    (
        "identifier inside repo-root tests/ is allowed",
        {"tests/t.rs": "const P: &str = \"--proc-dir\";\n"},
        set(),
        0,
    ),
    (
        "identifier inside crates/<crate>/tests/ is allowed",
        {"crates/demo/tests/t.rs": "const P: &str = \"--proc-dir\";\n"},
        set(),
        0,
    ),
    (
        "cfg(test) module ends at its real closing brace (braces in strings ignored)",
        {"crates/demo/src/unit.rs": "#[cfg(test)]\nmod tests {\n    const S: &str = \"}\";\n    fn f() -> &'static str { \"--proc-dir\" }\n}\npub fn after() -> &'static str { \"--proc-dir\" }\n"},
        {("crates/demo/src/unit.rs", 6, "--proc-dir")},
        1,
    ),
    (
        "cfg(not(feature = \"test-fault\")) is not a gate",
        {"crates/demo/src/neg.rs": "#[cfg(not(feature = \"test-fault\"))]\npub fn refuse() -> &'static str { \"--proc-dir\" }\n"},
        {("crates/demo/src/neg.rs", 1, "test-fault"), ("crates/demo/src/neg.rs", 2, "--proc-dir")},
        1,
    ),
    (
        "test-fault gate on an array element covers that element only",
        {"crates/demo/src/arr.rs": "const A: [&str; 3] = [\n    \"--init-config\",\n    #[cfg(feature = \"test-fault\")]\n    \"--insecure-kek-file\",\n    \"--keystore\",\n];\n"},
        set(),
        0,
    ),
    (
        "S7 section of deploy/apt/README.md is allowed, the rest of the file is not",
        {"deploy/apt/README.md": "# Title\n\n" + load_s7_anchor() + "\n\n`--proc-dir` inside the list\n\n## Other\n\n`--proc-dir` outside\n"},
        {("deploy/apt/README.md", 9, "--proc-dir")},
        1,
    ),
    (
        "clean tree has no hits",
        {"README.md": "no identifiers here\n", "crates/demo/src/ok.rs": "pub fn ok() {}\n"},
        set(),
        0,
    ),
]


def main():
    root = tempfile.mkdtemp(prefix="frozen-qa-selftest-")
    passed = 0
    try:
        for index, (name, files, expected, expected_exit) in enumerate(CASES):
            repo, sha = make_repo(root, "case-%02d" % index, files)
            code, hits, header_ok, out = run_check(repo, sha)
            if not header_ok:
                raise AssertionError("%s: header line missing" % name)
            if hits != expected:
                raise AssertionError(
                    "%s: hits expected=%s actual=%s" % (name, sorted(expected), sorted(hits))
                )
            if code != expected_exit:
                raise AssertionError("%s: exit expected=%d actual=%d" % (name, expected_exit, code))
            passed += 1
            print("PASS %s" % name)

        repo, sha = make_repo(root, "case-error", {"README.md": "x\n"})
        code, hits, _header_ok, _out = run_check(repo, "deadbeef")
        if code != 2 or hits:
            raise AssertionError("unknown commit must exit 2 with no hits, got exit %d" % code)
        passed += 1
        print("PASS unknown commit exits 2 (fail closed)")

        code, hits, _header_ok, _out = run_check(repo, "not-a-commit")
        if code != 2 or hits:
            raise AssertionError("malformed commit must exit 2 with no hits, got exit %d" % code)
        passed += 1
        print("PASS malformed commit exits 2 (fail closed)")
    except AssertionError as exc:
        print("FAIL %s" % exc)
        print("RESULT FAIL")
        return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print("%d assertions PASS" % passed)
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
