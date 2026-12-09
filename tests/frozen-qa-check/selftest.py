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


STORE_PATH = "crates/conet-node/src/store.rs"
# Shape of the store.rs read fault (J1239 item 4), 1-based lines: 2-5 gated twin, 6-9 cfg(not) no-op,
# 11 and 16 bound call sites. Line 6 (the cfg(not) attribute) is allowed by J1270 site 2 while the
# item after it has the same declaration head as the gated twin (lines 2-3).
STORE_TWIN = [
    "impl Store {",
    "    #[cfg(feature = \"test-fault\")]",
    "    fn injected_read_fault(&self, _key: &str) -> Result<(), redb::Error> {",
    "        Ok(())",
    "    }",
    "    #[cfg(not(feature = \"test-fault\"))]",
    "    fn injected_read_fault(&self, _key: &str) -> Result<(), redb::Error> {",
    "        Ok(())",
    "    }",
    "    fn read(&self, key: &str) -> Result<(), redb::Error> {",
    "        self.injected_read_fault(&key)?;",
    "        Ok(())",
    "    }",
    "    fn read_chain(&self, key: &str) -> Result<(), redb::Error> {",
    "        self.step()",
    "            .injected_read_fault(key)",
    "    }",
    "}",
]
STORE_UNBOUND_TAIL = [
    "    fn unbound(&self, other: &str) -> Result<(), redb::Error> {",
    "        self.injected_read_fault(other)?;",
    "        Ok(())",
    "    }",
    "}",
]
STORE_AGAIN_TAIL = [
    "    fn again(&self, key: &str) -> Result<(), redb::Error> {",
    "        self.injected_read_fault(&key)?;",
    "        Ok(())",
    "    }",
    "}",
]
STORE_TWIN_LINE = "\n".join(STORE_TWIN) + "\n"

SI_PATH = "crates/si-signer/src/main.rs"
# J1270 sites 4-6 (1-based): line 2 is the plain cfg(not) of site 4 (no twin). Lines 6-10 are the
# gated twin of site 5 (head: let result), line 11 is the cfg(not) attribute of site 5, line 12 its item.
SI_BASE = [
    "fn run(argv: &[String]) -> i32 {",
    "    #[cfg(not(feature = \"test-fault\"))]",
    "    if has_unknown_option(argv) {",
    "        return 2;",
    "    }",
    "    #[cfg(feature = \"test-fault\")]",
    "    let result = match arg(\"--insecure-kek-file\") {",
    "        Some(p) => kek::load_from(p),",
    "        None => kek::load(),",
    "    };",
    "    #[cfg(not(feature = \"test-fault\"))]",
    "    let result = kek::load();",
    "    let _ = result;",
    "    0",
    "}",
]
# Same as SI_BASE without the gated twin of site 5 (lines 6-10).
SI_NO_TWIN = SI_BASE[:5] + SI_BASE[10:]
# J1270 site 6 (1-based lines 16-25 when appended to SI_BASE): a gated twin and its cfg(not) line
# with the same head. Sites 5 and 6 share the line text, so they form one budget pool of two heads;
# the unbound-copy control needs all three sites present, as in the real file.
SI_SITE6 = [
    "    #[cfg(feature = \"test-fault\")]",
    "    let (home_base, root_home) = (",
    "        PathBuf::from(home_base),",
    "        PathBuf::from(root_home),",
    "    );",
    "    #[cfg(not(feature = \"test-fault\"))]",
    "    let (home_base, root_home) = (",
    "        PathBuf::from(\"/home\"),",
    "        PathBuf::from(\"/root\"),",
    "    );",
]
SI_TWIN_OTHER_FILE = (
    "fn other() {\n"
    "    #[cfg(feature = \"test-fault\")]\n"
    "    let result = match arg(\"--insecure-kek-file\") {\n"
    "        Some(p) => kek::load_from(p),\n"
    "        None => kek::load(),\n"
    "    };\n"
    "    let _ = result;\n"
    "}\n"
)
CONET_MAIN_PATH = "crates/conet-node/src/main.rs"
CONET_MAIN_TWIN = (
    "#[cfg(feature = \"test-fault\")]\n"
    "const FAIL_CLOSED_TEST_FLAGS: &[&str] = &[\"--evidence-log\"];\n"
    "#[cfg(not(feature = \"test-fault\"))]\n"
    "const FAIL_CLOSED_TEST_FLAGS: &[&str] = &[];\n"
)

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
        "old S7 heading gives no allowance: --proc-dir is counted inside and outside the former section",
        {"deploy/apt/README.md": "# Title\n\n## Test-only inputs in release builds (S7)\n\n`--proc-dir` inside the list\n\n## Other\n\n`--proc-dir` outside\n"},
        {("deploy/apt/README.md", 5, "--proc-dir"), ("deploy/apt/README.md", 9, "--proc-dir")},
        1,
    ),
    (
        "Cargo test-fault allowed under non-default [features] and [dev-dependencies]",
        {"crates/demo/Cargo.toml": "[package]\nname = \"demo\"\n\n[features]\ndefault = []\ntest-fault = []\n\n[dev-dependencies]\ndemo = { path = \".\", features = [\"test-fault\"] }\n"},
        set(),
        0,
    ),
    (
        "Cargo test-fault under [dependencies] is counted",
        {"crates/demo/Cargo.toml": "[package]\nname = \"demo\"\n\n[dependencies]\nother = { path = \"../other\", features = [\"test-fault\"] }\n"},
        {("crates/demo/Cargo.toml", 5, "test-fault")},
        1,
    ),
    (
        "multi-line default containing test-fault: element counted, structural hit reported",
        {"crates/demo/Cargo.toml": "[package]\nname = \"demo\"\n\n[features]\ndefault = [\n    \"test-fault\",\n]\n"},
        {
            ("crates/demo/Cargo.toml", 6, "test-fault"),
            ("crates/demo/Cargo.toml", 5, "structural:default-features-test-fault"),
        },
        1,
    ),
    (
        "exact allowance: first test-fault and first --insecure-dev-keys in tools/mixnet/run.sh",
        {"tools/mixnet/run.sh": "#!/usr/bin/env bash\ncargo build --features test-fault --target-dir x\n\"$T/conet-node\" --insecure-dev-keys --x\n"},
        set(),
        0,
    ),
    (
        "exact allowance covers one hit: a second test-fault in the same file is counted",
        {"tools/mixnet/run.sh": "cargo build --features test-fault\ncargo build --features test-fault\n"},
        {("tools/mixnet/run.sh", 2, "test-fault")},
        1,
    ),
    (
        "exact allowance does not cover another path",
        {"tools/other/run.sh": "cargo build --features test-fault\n"},
        {("tools/other/run.sh", 1, "test-fault")},
        1,
    ),
    (
        "named block TEST_INPUT_MARKERS in scripts/build_deb.py is allowed; another definition is counted",
        {"scripts/build_deb.py": "TEST_INPUT_MARKERS = (\n    b\"--insecure-dev-keys\",\n    b\"--insecure-kek-file\",\n)\n\nOTHER = (b\"--insecure-dev-keys\",)\n"},
        {("scripts/build_deb.py", 6, "--insecure-dev-keys")},
        1,
    ),
    (
        "form 2: empty cfg(not) no-op with a matching signature is not counted",
        {"crates/demo/src/atomic.rs": "#[cfg(feature = \"test-fault\")]\nfn fault(point: &str) {\n    if let Ok(v) = std::env::var(\"CONET_TEST_FAULT\") { let _ = (point, v); }\n}\n#[cfg(not(feature = \"test-fault\"))]\n#[inline(always)]\nfn fault(_point: &str) {}\n"},
        set(),
        0,
    ),
    (
        "form 2: a statement in the cfg(not) body is counted",
        {"crates/demo/src/atomic.rs": "#[cfg(feature = \"test-fault\")]\nfn fault(point: &str) {\n    let _ = point;\n}\n#[cfg(not(feature = \"test-fault\"))]\nfn fault(_point: &str) {\n    let _ = std::env::var(\"CONET_TEST_FAULT\");\n}\n"},
        {
            ("crates/demo/src/atomic.rs", 5, "test-fault"),
            ("crates/demo/src/atomic.rs", 6, "fn fault("),
            ("crates/demo/src/atomic.rs", 7, "CONET_TEST_FAULT"),
        },
        1,
    ),
    (
        "form 2: a signature that differs from the gated fn is counted",
        {"crates/demo/src/atomic.rs": "#[cfg(feature = \"test-fault\")]\nfn fault(point: &str, n: u32) {\n    let _ = (point, n);\n}\n#[cfg(not(feature = \"test-fault\"))]\nfn fault(_point: &str) {}\n"},
        {
            ("crates/demo/src/atomic.rs", 5, "test-fault"),
            ("crates/demo/src/atomic.rs", 6, "fn fault("),
        },
        1,
    ),
    (
        "form 2 without a gated counterpart is counted",
        {"crates/demo/src/lone.rs": "#[cfg(not(feature = \"test-fault\"))]\nfn fault(_point: &str) {}\n"},
        {
            ("crates/demo/src/lone.rs", 1, "test-fault"),
            ("crates/demo/src/lone.rs", 2, "fn fault("),
        },
        1,
    ),
    (
        "statement gate ends at its semicolon: the next statement is counted",
        {"crates/demo/src/over.rs": "pub fn f() {\n    #[cfg(feature = \"test-fault\")]\n    let a = \"--proc-dir\";\n    let b = \"--proc-dir\";\n    let _ = (a, b);\n}\n"},
        {("crates/demo/src/over.rs", 4, "--proc-dir")},
        1,
    ),
    (
        "form 1: a function wholly inside the test-fault gate is not counted",
        {"crates/demo/src/form_a.rs": "#[cfg(feature = \"test-fault\")]\nfn injected(p: &str) -> Result<(), String> {\n    if p == \"x\" {\n        return Err(\"injected read error\".into());\n    }\n    Ok(())\n}\n"},
        set(),
        0,
    ),
    (
        "store-like: ungated declaration is counted; the gated block is not",
        {"crates/demo/src/store_like.rs": "impl Store {\n    fn injected_read_fault(&self, _key: &str) -> Result<(), redb::Error> {\n        #[cfg(feature = \"test-fault\")]\n        if let Some(e) = self.read_fault.get(_key) {\n            return Err(e.clone());\n        }\n        Ok(())\n    }\n}\n"},
        {("crates/demo/src/store_like.rs", 2, "injected_read_fault")},
        1,
    ),
    (
        "line allowance (J1226 item 2): the exact atomic.rs fault lines are allowed",
        {"crates/si-signer/src/atomic.rs": "pub fn run() {\n    fault(\"before_link\");\n    fault(\"after_link\");\n}\n"},
        set(),
        0,
    ),
    (
        "line allowance: changing one character of the atomic.rs fault line counts it again",
        {"crates/si-signer/src/atomic.rs": "pub fn run() {\n    fault(\"before_lnk\");\n    fault(\"after_link\");\n}\n"},
        {("crates/si-signer/src/atomic.rs", 2, "fault-point-call")},
        1,
    ),
    (
        "line allowance: the same fault line in another path is counted",
        {"crates/demo/src/atomic.rs": "pub fn run() {\n    fault(\"before_link\");\n}\n"},
        {("crates/demo/src/atomic.rs", 2, "fault-point-call")},
        1,
    ),
    (
        "line allowance (J1226 item 3): the exact cfg_attr attribute in main.rs is allowed",
        {"crates/si-signer/src/main.rs": "#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst X: u8 = 1;\n"},
        set(),
        0,
    ),
    (
        "line allowance: another cfg_attr form with test-fault is counted",
        {"crates/si-signer/src/main.rs": "#[cfg_attr(feature = \"test-fault\", allow(unused))]\nconst X: u8 = 1;\n"},
        {("crates/si-signer/src/main.rs", 1, "test-fault")},
        1,
    ),
    (
        "line allowance: the exact cfg_attr in another path is counted",
        {"crates/demo/src/main.rs": "#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst X: u8 = 1;\n"},
        {("crates/demo/src/main.rs", 1, "test-fault")},
        1,
    ),
    (
        "line allowance (J1270 item 2): three identical cfg_attr are allowed, a fourth is counted",
        {"crates/si-signer/src/main.rs": "#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst A: u8 = 1;\n#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst B: u8 = 2;\n#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst C: u8 = 3;\n#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst D: u8 = 4;\n"},
        {("crates/si-signer/src/main.rs", 7, "test-fault")},
        1,
    ),
    (
        "evidence identifiers (J1226 item 4): product source is counted",
        {"crates/demo/src/log.rs": "let p = \"--evidence-log\";\nlet f = \"evidence.jsonl\";\n"},
        {("crates/demo/src/log.rs", 1, "--evidence-log"), ("crates/demo/src/log.rs", 2, "evidence.jsonl")},
        1,
    ),
    (
        "evidence identifiers: tests/ is allowed",
        {"tests/evidence.rs": "let p = \"--evidence-log\";\nlet f = \"evidence.jsonl\";\n"},
        set(),
        0,
    ),
    (
        "store.rs read fault (J1239 item 4, J1270 site 2): bound lines and the cfg(not) attribute with a matching twin head are allowed",
        {STORE_PATH: STORE_TWIN_LINE},
        set(),
        0,
    ),
    (
        "store.rs read fault: an unbound new injected_read_fault call is counted",
        {STORE_PATH: "\n".join(STORE_TWIN[:-1] + STORE_UNBOUND_TAIL) + "\n"},
        {(STORE_PATH, 19, "injected_read_fault")},
        1,
    ),
    (
        "store.rs read fault: removing the test-fault gated twin voids all three allowances",
        {STORE_PATH: "\n".join([STORE_TWIN[0]] + STORE_TWIN[5:]) + "\n"},
        {
            (STORE_PATH, 2, "test-fault"),
            (STORE_PATH, 3, "injected_read_fault"),
            (STORE_PATH, 7, "injected_read_fault"),
            (STORE_PATH, 12, "injected_read_fault"),
        },
        1,
    ),
    (
        "store.rs read fault: a second copy of a bound call site exceeds max_hits and is counted",
        {STORE_PATH: "\n".join(STORE_TWIN[:-1] + STORE_AGAIN_TAIL) + "\n"},
        {(STORE_PATH, 19, "injected_read_fault")},
        1,
    ),
    (
        "J1270 sites 4-6 in place: the plain cfg(not) is allowed once, the cfg(not) with its twin head is allowed",
        {SI_PATH: "\n".join(SI_BASE) + "\n"},
        set(),
        0,
    ),
    (
        "J1270 site 1 in place: the cfg(not) const with its gated twin head is allowed",
        {CONET_MAIN_PATH: CONET_MAIN_TWIN},
        set(),
        0,
    ),
    (
        # The plain site 4 stays in the fixture: without it the plain entry would take the line.
        "J1270 negative 1: deleting the gated twin counts the cfg(not) line of site 5",
        {SI_PATH: "\n".join(SI_NO_TWIN) + "\n"},
        {(SI_PATH, 6, "test-fault")},
        1,
    ),
    (
        "J1270 negative 2: changing one character of the twin head counts the cfg(not) line",
        {SI_PATH: "\n".join(SI_BASE[:6] + ["    let results = match arg(\"--insecure-kek-file\") {"] + SI_BASE[7:]) + "\n"},
        {(SI_PATH, 11, "test-fault")},
        1,
    ),
    (
        "J1270 negative 3: moving the twin to another file counts the cfg(not) line",
        {SI_PATH: "\n".join(SI_NO_TWIN) + "\n", "crates/si-signer/src/twin.rs": SI_TWIN_OTHER_FILE},
        {(SI_PATH, 6, "test-fault")},
        1,
    ),
    (
        "J1270 negative 4: with sites 4-6 in place, an unbound copy of a twin-checked cfg(not) line is counted",
        {SI_PATH: "\n".join(SI_BASE + SI_SITE6 + [
            "",
            "fn other(argv: &[String]) -> i32 {",
            "    #[cfg(feature = \"test-fault\")]",
            "    let result = match arg(\"--insecure-kek-file\") {",
            "        Some(p) => kek::load_from(p),",
            "        None => kek::load(),",
            "    };",
            "    #[cfg(not(feature = \"test-fault\"))]",
            "    let result = kek::load();",
            "    let _ = result;",
            "    0",
            "}",
        ]) + "\n"},
        {(SI_PATH, 33, "test-fault")},
        1,
    ),
    (
        "J1270 site 4 negative: a second copy of the plain cfg(not) line in the same file is counted",
        {SI_PATH: "fn run(argv: &[String]) -> i32 {\n    #[cfg(not(feature = \"test-fault\"))]\n    if has_unknown_option(argv) {\n        return 2;\n    }\n    #[cfg(not(feature = \"test-fault\"))]\n    if has_unknown_option(argv) {\n        return 3;\n    }\n    0\n}\n"},
        {(SI_PATH, 6, "test-fault")},
        1,
    ),
    (
        "J1270 site 3 negative: the exact cfg_attr in another file of the same crate is counted",
        {"crates/si-signer/src/other.rs": "#[cfg_attr(feature = \"test-fault\", allow(dead_code))]\nconst X: u8 = 1;\n"},
        {("crates/si-signer/src/other.rs", 1, "test-fault")},
        1,
    ),
    (
        "clean tree has no hits",
        {"README.md": "no identifiers here\n", "crates/demo/src/ok.rs": "pub fn ok() {}\n"},
        set(),
        0,
    ),
    (
        "mutation (S3): a CONET_PRESTART_X override in the packaged prestart script is counted",
        {"deploy/apt/scripts/conet-node-prestart-upgrade": "#!/bin/bash\nSRC=\"${CONET_PRESTART_X:-/etc/apt/sources.list.d/conet-node.sources}\"\n"},
        {("deploy/apt/scripts/conet-node-prestart-upgrade", 2, "CONET_PRESTART_")},
        1,
    ),
    (
        "CONET_PRESTART_ named in scripts/test_prestart_upgrade.py is allowed (scripts-test location)",
        {"scripts/test_prestart_upgrade.py": "assert 'CONET_PRESTART_' not in text\n"},
        set(),
        0,
    ),
]


def check_store_allowances():
    """The store.rs allowances are fixed: three J1239 entries bound by name to a gated twin, and one
    J1270 site 2 entry bound to the twin's item head."""
    with open(os.path.join(HERE, "identifiers.json"), "rb") as handle:
        manifest = json.loads(handle.read().decode("utf-8"))
    rules = [rule for rule in manifest["line_allowances"] if rule["path"] == STORE_PATH]
    by_name = [rule for rule in rules if rule.get("requires_gated_twin") is True]
    by_head = [rule for rule in rules if rule.get("requires_gated_twin_head") is True]
    if len(rules) != 4 or len(by_name) != 3 or len(by_head) != 1:
        raise AssertionError(
            "store.rs allowances must be exactly 3 requires_gated_twin entries (J1239) "
            "and 1 requires_gated_twin_head entry (J1270 site 2)"
        )
    if by_head[0]["identifier"] != "test-fault" or by_head[0]["line_text"] != '#[cfg(not(feature = "test-fault"))]':
        raise AssertionError("store.rs head-checked allowance must be the cfg(not) attribute line")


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

        check_store_allowances()
        passed += 1
        print("PASS store.rs allowances are fixed: 3 name-twin entries (J1239) and 1 head-twin entry (J1270)")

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
