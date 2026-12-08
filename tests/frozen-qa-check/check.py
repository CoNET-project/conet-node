#!/usr/bin/env python3
"""frozen-qa-check: find QA identifiers in one frozen conet-node commit.

Usage (run with -I, standard library only):

    /usr/bin/python3 -I tests/frozen-qa-check/check.py --repo <git-repo> --commit <sha>

The checker reads only committed objects of the requested commit (git ls-tree
and git cat-file --batch). It never reads the working tree or any built
artifact. The identifier manifest (identifiers.json) and this file are read from
the checker's own directory; see README.md for how a formal freeze pins them.

Exit status: 0 = no hits, 1 = one or more hits, 2 = usage or git error.
Output: a header line, one "HIT <file>:<line> <identifier>" line per hit, and a
RESULT line. Line contents are never printed.

Allowed (not counted):
  - repo-root tests/ and crates/<crate>/tests/ (see identifiers.json)
  - scripts/test_*.py
  - the S7 section of deploy/apt/README.md (section-bound)
  - Rust items, statements, blocks, fields, variants and array elements gated by
    #[cfg(test)] or #[cfg(feature = "test-fault")]; file-level #![cfg(...)]
  - form 2: #[cfg(not(feature = "test-fault"))] on an empty fn whose signature
    matches the test-fault-gated fn of the same name in the same file
  - Cargo.toml: test-fault in a non-default [features] key, and in dev-dependencies
  - exact file + identifier allowances (manifest exact_allowances, with max_hits)
  - named blocks (manifest named_blocks): the block starting at a named line
  - line allowances (manifest line_allowances): one file, one identifier, and
    one exact stripped line text (compared by sha256), with max_hits. A changed
    line text stops the allowance and the line is counted again.
  - requires_gated_twin (line allowances, J1239 item 4): the allowance also needs
    a fn of the same name in the same file directly under
    #[cfg(feature = "test-fault")] (other attributes may sit in between). Without
    that gated fn the line is counted.
  - requires_gated_twin_head (line allowances, J1270 item 1): the line is a
    #[cfg(not(feature = "test-fault"))] attribute. The item after it must have the
    same declaration head (the text before its first "=", "{" or ";", whitespace
    collapsed) as an item directly under #[cfg(feature = "test-fault")] in the same
    file. Without such a twin the line is counted.
Not allowed (counted): #[cfg(not(...))] other than form 2; a statement after a
gated statement in the same function; any identifier in a comment is not counted
in Rust (comments are not compiled), but is counted in strings and code.
"""

import argparse
import bisect
import hashlib
import json
import os
import re
import subprocess
import sys

CHECKER_VERSION = "1.3.0"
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
HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST_PATH = os.path.join(HERE, "identifiers.json")
NUL = "\x00"

ATTR_TEST_RE = re.compile(r'#\[\s*cfg\s*\(\s*test\s*\)\s*\]')
ATTR_FAULT_RE = re.compile(r'#\[\s*cfg\s*\(\s*feature\s*=\s*"test-fault"\s*\)\s*\]')
ATTR_NOT_FAULT_RE = re.compile(r'#\[\s*cfg\s*\(\s*not\s*\(\s*feature\s*=\s*"test-fault"\s*\)\s*\)\s*\]')
ATTR_FAULT_FN_TMPL = (
    r'#\[\s*cfg\s*\(\s*feature\s*=\s*"test-fault"\s*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*'
    r'(?:pub(?:\([^)]*\))?\s+)?fn\s+%s\s*\('
)
INNER_GATE_RE = re.compile(r'#!\[\s*cfg\s*\(\s*(?:test|feature\s*=\s*"test-fault")\s*\)\s*\]')
# Tokens that start a comment, a string, a char literal or a lifetime, or a raw string.
RUST_TOKEN_RE = re.compile(r'//|/\*|\bb"|"|\bb\'|\'|\b(?:br|r)(?P<h>#*)"')
# Element-level attribute detection: a struct field or an enum variant follows the attribute.
FIELD_AFTER_RE = re.compile(r'\s*(?:pub(?:\([^)]*\))?\s+)?[A-Za-z_][A-Za-z0-9_]*\s*:(?!:)')
VARIANT_AFTER_RE = re.compile(r'\s*[A-Z][A-Za-z0-9_]*\s*[,}(]')
FN_HEAD_RE = re.compile(
    r'\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('
)
FEATURES_HEADER_RE = re.compile(r'^\[features\]\s*(?:#.*)?$')
DEFAULT_KEY_RE = re.compile(r'^default\s*=')
CARGO_SECTION_RE = re.compile(r'^\[\s*([^\]]+?)\s*\]')
CARGO_KEY_RE = re.compile(r'^["\']?([A-Za-z0-9_.\-]+)["\']?\s*=')
CARGO_DEV_SECTION_RE = re.compile(r'^(?:target\..+\.)?dev-dependencies(?:\..+)?$')


class CheckError(Exception):
    pass


def run_git(repo, args, stdin_bytes=b""):
    cmd = [GIT_BIN, "-C", repo] + list(args)
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=GIT_ENV,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CheckError("git %s could not run (%s)" % (args[0], exc.__class__.__name__))
    if proc.returncode != 0:
        raise CheckError("git %s failed (exit %d)" % (args[0], proc.returncode))
    return proc.stdout


def load_manifest():
    try:
        with open(MANIFEST_PATH, "rb") as handle:
            manifest = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise CheckError("manifest unreadable (%s)" % exc.__class__.__name__)
    required = (
        "manifest_version", "identifiers", "allowed_locations", "s7_sections",
        "packaging_recipes", "structural", "cargo_feature_rule", "exact_allowances", "named_blocks",
        "line_allowances",
    )
    for key in required:
        if key not in manifest:
            raise CheckError("manifest missing key %s" % key)
    ids = [entry["id"] for entry in manifest["identifiers"]]
    if len(ids) != len(set(ids)):
        raise CheckError("manifest has duplicate identifier ids")
    for rule in manifest["line_allowances"]:
        for key in ("path", "identifier", "line_text", "max_hits"):
            if key not in rule:
                raise CheckError("line_allowances entry missing %s" % key)
        if rule["identifier"] not in ids:
            raise CheckError("line_allowances names an identifier that is not in the manifest")
        if rule.get("requires_gated_twin_head"):
            # Only the cfg(not) attribute line has an item after it whose head can be compared.
            if rule["line_text"].strip() != '#[cfg(not(feature = "test-fault"))]':
                raise CheckError("requires_gated_twin_head is only for the cfg(not) attribute line")
    return manifest


def line_digest(text):
    """sha256 of the line text with leading and trailing whitespace removed."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def compile_identifiers(manifest):
    compiled = []
    for entry in manifest["identifiers"]:
        kind = entry["kind"]
        if kind == "literal":
            regex = r"(?<![A-Za-z0-9_])" + re.escape(entry["pattern"]) + r"(?![A-Za-z0-9_])"
        elif kind == "regex":
            regex = entry["pattern"]
        else:
            raise CheckError("manifest identifier kind unknown")
        compiled.append((entry["id"], re.compile(regex)))
    return compiled


def parse_ls_tree(raw):
    entries = []
    for record in raw.split(b"\x00"):
        if not record:
            continue
        tab = record.find(b"\t")
        if tab < 0:
            raise CheckError("malformed ls-tree record")
        meta = record[:tab].split(b" ")
        if len(meta) != 3:
            raise CheckError("malformed ls-tree metadata")
        mode, typ, oid = (part.decode("ascii") for part in meta)
        path = record[tab + 1:].decode("utf-8", errors="surrogateescape")
        entries.append((mode, typ, oid, path))
    return entries


def read_blobs(repo, oids):
    unique = sorted(set(oids))
    if not unique:
        return {}
    raw = run_git(repo, ["cat-file", "--batch"], ("\n".join(unique) + "\n").encode("ascii"))
    blobs = {}
    pos = 0
    for oid in unique:
        eol = raw.find(b"\n", pos)
        if eol < 0:
            raise CheckError("cat-file output truncated")
        header = raw[pos:eol].split(b" ")
        pos = eol + 1
        if len(header) != 3 or header[0].decode("ascii") != oid or header[1] != b"blob":
            raise CheckError("object is not a readable blob")
        size = int(header[2])
        blobs[oid] = raw[pos:pos + size]
        pos += size + 1
    return blobs


def rust_views(text):
    """Return (masked, code). masked: comments blanked, strings kept.
    code: comments and strings replaced by NUL, so brace and bracket scans see code only."""
    n = len(text)
    masked = list(text)
    code = list(text)

    def blank(start, end, comment):
        for k in range(start, end):
            code[k] = NUL
            if comment and text[k] != "\n":
                masked[k] = " "

    pos = 0
    while True:
        m = RUST_TOKEN_RE.search(text, pos)
        if m is None:
            break
        start = m.start()
        tok = m.group(0)
        if tok == "//":
            end = text.find("\n", start)
            end = n if end < 0 else end
            blank(start, end, True)
            pos = end
        elif tok == "/*":
            depth = 1
            j = start + 2
            while j < n and depth > 0:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            end = min(j, n)
            blank(start, end, True)
            pos = end
        elif tok in ('"', 'b"'):
            quote = m.end() - 1
            j = quote + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            end = min(j + 1, n)
            blank(start, end, False)
            pos = end
        elif tok in ("'", "b'"):
            quote = m.end() - 1
            if quote + 1 < n and text[quote + 1] == "\\":
                j = quote + 3
                while j < n and text[j] != "'":
                    j += 1
                end = min(j + 1, n)
                blank(start, end, False)
                pos = end
            elif quote + 2 < n and text[quote + 2] == "'":
                end = quote + 3
                blank(start, end, False)
                pos = end
            else:
                pos = m.end()  # lifetime or label: not a literal
        else:
            hashes = m.group("h")
            close = '"' + hashes
            k = text.find(close, m.end())
            end = n if k < 0 else k + len(close)
            blank(start, end, False)
            pos = end
    return "".join(masked), "".join(code)


def match_brace(code, j):
    depth = 0
    k = j
    while k < len(code):
        c = code[k]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return len(code) - 1


def match_paren(code, j):
    depth = 0
    k = j
    while k < len(code):
        c = code[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return None


def prev_code_char(code, idx):
    j = idx - 1
    while j >= 0 and (code[j].isspace() or code[j] == NUL):
        j -= 1
    return code[j] if j >= 0 else ""


def element_end(code, start):
    depth = 0
    j = start
    while j < len(code):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c == "," and depth == 0:
            return j
        j += 1
    return len(code)


def statement_end(code, start):
    depth = 0
    j = start
    while j < len(code):
        c = code[j]
        if c == "{":
            k = match_brace(code, j)
            if depth == 0:
                return k + 1
            j = k + 1
            continue
        if c in "([":
            depth += 1
        elif c in ")]":
            if depth == 0:
                return j
            depth -= 1
        elif c == "}":
            return j
        elif c == ";" and depth == 0:
            return j + 1
        j += 1
    return len(code)


def gated_item_end(code, attr_start, after):
    prev = prev_code_char(code, attr_start)
    rest = code[after:after + 256]
    if prev in (",", "(", "[") or FIELD_AFTER_RE.match(rest) or VARIANT_AFTER_RE.match(rest):
        return element_end(code, after)
    return statement_end(code, after)


def rust_gate_intervals(masked, code):
    intervals = []
    for regex in (ATTR_TEST_RE, ATTR_FAULT_RE):
        for m in regex.finditer(masked):
            start = m.start()
            if code[start] == NUL:  # attribute text inside a string
                continue
            intervals.append((start, gated_item_end(code, start, m.end())))
    return intervals


def norm_params(text):
    parts = []
    depth = 0
    cur = []
    for c in text:
        if c in "([<":
            depth += 1
        elif c in ")]>":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    if "".join(cur).strip():
        parts.append("".join(cur))
    out = []
    for part in parts:
        part = re.sub(r"\s+", "", part)
        if not part:
            continue
        if ":" in part:
            part = part.split(":", 1)[1]  # drop the parameter name, keep the type
        out.append(part)
    return out


def fn_signature(code, paren):
    """Return (params, return_type, open_brace, close_brace) for the fn whose '(' is at paren,
    or None when the item has no body."""
    rp = match_paren(code, paren)
    if rp is None:
        return None
    brace = code.find("{", rp + 1)
    semi = code.find(";", rp + 1)
    if brace < 0 or (0 <= semi < brace):
        return None
    ret = re.sub(r"\s+", "", code[rp + 1:brace])
    return norm_params(code[paren + 1:rp]), ret, brace, match_brace(code, brace)


def form2_intervals(masked, code):
    """Form 2: #[cfg(not(feature = "test-fault"))] on an empty fn whose signature equals the
    test-fault-gated fn of the same name in the same file. The whole item is allowed."""
    intervals = []
    for m in ATTR_NOT_FAULT_RE.finditer(masked):
        start = m.start()
        if code[start] == NUL:
            continue
        head = FN_HEAD_RE.match(code, m.end())
        if head is None:
            continue
        name = head.group(1)
        sig = fn_signature(code, head.end() - 1)
        if sig is None:
            continue
        params, ret, brace, close = sig
        if code[brace + 1:close].strip(" \t\r\n" + NUL):
            continue  # body is not empty
        matched = False
        for cm in re.finditer(ATTR_FAULT_FN_TMPL % re.escape(name), masked):
            if code[cm.start()] == NUL:
                continue
            csig = fn_signature(code, cm.end() - 1)
            if csig is not None and csig[0] == params and csig[1] == ret:
                matched = True
                break
        if matched:
            intervals.append((start, close + 1))
    return intervals


def gated_twin_exists(masked, code, name):
    """True when this file holds a fn called `name` directly under #[cfg(feature = "test-fault")]
    (other attributes may sit in between). Checked by the checker, not by a comment. Used only by
    line allowances that set requires_gated_twin; a file without code (non-Rust) never qualifies."""
    if code is None:
        return False
    for cm in re.finditer(ATTR_FAULT_FN_TMPL % re.escape(name), masked):
        if code[cm.start()] != NUL:
            return True
    return False


def item_head_at(code, start):
    """Declaration head of the item that starts at start (code view, strings and comments masked).
    Further attributes are skipped; the head runs to the first "=", "{", ";" or "}" outside (), [].
    Whitespace and masked characters are removed. Returns "" when no item follows."""
    n = len(code)
    i = start
    while True:
        while i < n and code[i] in " \t\r\n":
            i += 1
        if not code.startswith("#[", i):
            break
        depth = 0
        j = i + 1
        while j < n:
            if code[j] == "[":
                depth += 1
            elif code[j] == "]":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= n:
            return ""
        i = j + 1
    depth = 0
    j = i
    while j < n:
        c = code[j]
        if c in "([":
            depth += 1
        elif c in ")]":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c in "={;}":
            break
        j += 1
    return "".join(ch for ch in code[i:j] if not ch.isspace() and ch != NUL)


def gated_twin_head_matches(masked, code, pos):
    """True when the item after the #[cfg(not(feature = "test-fault"))] attribute that contains pos
    has the same declaration head (item_head_at) as an item directly under
    #[cfg(feature = "test-fault")] in this file. Checked by the checker. A file without code
    (non-Rust) never qualifies."""
    if code is None:
        return False
    end = code.find("]", pos)
    if end < 0:
        return False
    want = item_head_at(code, end + 1)
    if not want:
        return False
    for m in ATTR_FAULT_RE.finditer(masked):
        if code[m.start()] == NUL:
            continue
        if item_head_at(code, m.end()) == want:
            return True
    return False


def rust_file_is_test_only(masked, code):
    for m in INNER_GATE_RE.finditer(masked):
        if code[m.start()] != NUL:
            return True
    return False


def in_intervals(pos, intervals):
    for start, end in intervals:
        if start <= pos < end:
            return True
    return False


def named_block_intervals(text, manifest, path):
    out = []
    for block in manifest["named_blocks"]:
        if block["path"] != path:
            continue
        m = re.search(block["start_regex"], text, re.M)
        if m is None:
            continue
        depth = 0
        opened = False
        end = None
        j = m.end()
        while j < len(text):
            c = text[j]
            if c in "([{":
                depth += 1
                opened = True
            elif c in ")]}":
                depth -= 1
                if opened and depth == 0:
                    end = j + 1
                    break
            elif c == "\n" and not opened:
                end = j
                break
            j += 1
        if end is None:
            end = len(text)
        out.append((m.start(), end))
    return out


def cargo_allowed_lines(text, manifest):
    rule = manifest["cargo_feature_rule"]
    allowed = set()
    section = ""
    cur_key = ""
    for idx, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            head = CARGO_SECTION_RE.match(line)
            section = head.group(1) if head else ""
            cur_key = ""
            continue
        key = CARGO_KEY_RE.match(line)
        if key:
            cur_key = key.group(1)
        if section == "features":
            if cur_key != rule["features_excluded_key"]:
                allowed.add(idx)
        elif rule["dev_dependency_sections"] and CARGO_DEV_SECTION_RE.match(section):
            allowed.add(idx)
    return allowed


def allowed_location(path, manifest):
    for rule in manifest["allowed_locations"]:
        if re.search(rule["regex"], path):
            return rule["id"]
    return None


def is_packaging_recipe(path, manifest):
    for rule in manifest["packaging_recipes"]:
        if re.search(rule["regex"], path):
            return True
    return False


def s7_line_range(path, text, manifest):
    for section in manifest["s7_sections"]:
        if section["path"] != path:
            continue
        lines = text.split("\n")
        for idx, line in enumerate(lines):
            if line.rstrip("\r") == section["start_line"]:
                end = len(lines)
                for k in range(idx + 1, len(lines)):
                    if lines[k].startswith("## "):
                        end = k
                        break
                return (idx, end)
        return None
    return None


def cargo_default_lines(text, forbidden):
    lines = text.split("\n")
    in_features = False
    found = []
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if stripped.startswith("["):
            in_features = FEATURES_HEADER_RE.match(stripped) is not None
            idx += 1
            continue
        if in_features and DEFAULT_KEY_RE.match(stripped):
            block = []
            depth = 0
            opened = False
            end = idx
            while True:
                line = lines[end]
                block.append(line)
                depth += line.count("[") - line.count("]")
                if "[" in line:
                    opened = True
                if not opened or depth <= 0 or end + 1 >= len(lines):
                    break
                end += 1
            value = "\n".join(block)
            for token in forbidden:
                if re.search(r'["\']' + re.escape(token) + r'["\']', value):
                    found.append(idx + 1)
                    break
            idx = end + 1
            continue
        idx += 1
    return found


def exact_budget(path, manifest):
    budget = {}
    for rule in manifest["exact_allowances"]:
        if rule["path"] == path:
            budget[rule["identifier"]] = budget.get(rule["identifier"], 0) + int(rule["max_hits"])
    return budget


def scan_text(path, text, compiled, manifest):
    hits = []
    code = None
    if path.endswith(".rs"):
        masked, code = rust_views(text)
        if rust_file_is_test_only(masked, code):
            return hits
        allowed = rust_gate_intervals(masked, code) + form2_intervals(masked, code)
        scan = masked
    else:
        allowed = []
        scan = text
    allowed += named_block_intervals(text, manifest, path)
    cargo_lines = cargo_allowed_lines(text, manifest) if os.path.basename(path) == "Cargo.toml" else set()
    cargo_ident = manifest["cargo_feature_rule"]["identifier"]
    s7 = s7_line_range(path, text, manifest)
    budget = exact_budget(path, manifest)
    line_rules = [rule for rule in manifest["line_allowances"] if rule["path"] == path]
    line_budget = [int(rule["max_hits"]) for rule in line_rules]
    line_digests = [line_digest(rule["line_text"]) for rule in line_rules]
    # Entries that check a twin head are tried before plain entries with the same line text, so a
    # plain entry cannot use up a hit that only a head-checked entry may allow.
    line_order = sorted(
        range(len(line_rules)),
        key=lambda k: 0 if line_rules[k].get("requires_gated_twin_head") else 1,
    )
    text_lines = text.split("\n")
    newlines = [m.start() for m in re.finditer("\n", scan)]
    for ident, regex in compiled:
        for m in regex.finditer(scan):
            pos = m.start()
            if allowed and in_intervals(pos, allowed):
                continue
            line_idx = bisect.bisect_right(newlines, pos)
            if s7 is not None and s7[0] <= line_idx < s7[1]:
                continue
            if ident == cargo_ident and (line_idx + 1) in cargo_lines:
                continue
            if budget.get(ident, 0) > 0:
                budget[ident] -= 1
                continue
            if line_rules:
                digest = line_digest(text_lines[line_idx])
                allowed_here = False
                for k in line_order:
                    rule = line_rules[k]
                    if rule["identifier"] != ident or line_digests[k] != digest or line_budget[k] <= 0:
                        continue
                    if rule.get("requires_gated_twin") and not gated_twin_exists(scan, code, ident):
                        continue
                    if rule.get("requires_gated_twin_head") and not gated_twin_head_matches(scan, code, pos):
                        continue
                    line_budget[k] -= 1
                    allowed_here = True
                    break
                if allowed_here:
                    continue
            hits.append((path, line_idx + 1, ident))
    return hits


def structural_hits(path, text, manifest):
    hits = []
    structural = manifest["structural"]
    if os.path.basename(path) == "Cargo.toml" and allowed_location(path, manifest) is None:
        for line_no in cargo_default_lines(text, structural["cargo_default_forbidden"]):
            hits.append((path, line_no, "structural:default-features-test-fault"))
    if is_packaging_recipe(path, manifest):
        for line_no, line in enumerate(text.split("\n"), 1):
            if "--features" in line and "--features" in structural["recipe_forbidden"]:
                hits.append((path, line_no, "structural:recipe-features"))
            if "test-fault" in line and "test-fault" in structural["recipe_forbidden"]:
                hits.append((path, line_no, "structural:recipe-test-fault"))
    return hits


def parse_ls_tree_paths(entries):
    return [(oid, path) for _mode, typ, oid, path in entries if typ == "blob"]


def scan(repo, commit_arg):
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit_arg):
        raise CheckError("commit must be 7 to 40 lowercase hexadecimal characters")
    manifest = load_manifest()
    compiled = compile_identifiers(manifest)
    full = run_git(repo, ["rev-parse", "--verify", "--quiet", commit_arg + "^{commit}"]).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", full):
        raise CheckError("commit did not resolve to a full object name")
    entries = parse_ls_tree(run_git(repo, ["ls-tree", "-r", "-z", "--full-tree", full]))
    blob_items = parse_ls_tree_paths(entries)
    blobs = read_blobs(repo, [oid for oid, _path in blob_items])
    hits = []
    for oid, path in blob_items:
        text = blobs[oid].decode("utf-8", errors="replace")
        if allowed_location(path, manifest) is None:
            hits.extend(scan_text(path, text, compiled, manifest))
        hits.extend(structural_hits(path, text, manifest))
    return full, manifest, hits


def printable(path):
    return path.encode("utf-8", errors="backslashreplace").decode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find QA identifiers in a frozen commit.")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args(argv)
    try:
        full, manifest, hits = scan(args.repo, args.commit)
    except CheckError as exc:
        sys.stderr.write("frozen-qa-check ERROR: %s\n" % exc)
        return 2
    hits.sort(key=lambda item: (item[0], item[1], item[2]))
    sys.stdout.write(
        "frozen-qa-check checker=%s manifest=%s commit=%s hits=%d\n"
        % (CHECKER_VERSION, manifest["manifest_version"], full, len(hits))
    )
    for path, line_no, ident in hits:
        sys.stdout.write("HIT %s:%d %s\n" % (printable(path), line_no, ident))
    sys.stdout.write("RESULT %s\n" % ("PASS" if not hits else "FAIL"))
    return 0 if not hits else 1


if __name__ == "__main__":
    sys.exit(main())
