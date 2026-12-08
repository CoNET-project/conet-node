#!/usr/bin/env python3
"""Retire the managed TS node, record an OS upgrade and install from signed APT on this host."""

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import uuid


TS_UNIT = "conet.service"
RUST_UNITS = ("conet-node.service", "conet-signer.service", "conet-node-first-start.service")
RUST_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "Job", "MainPID", "ControlPID")
STATE_DIRECTORY = Path("/var/lib/conet-node-deploy")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
CGROUP = Path("/sys/fs/cgroup")
APT_SOURCES = Path("/etc/apt/sources.list.d")
APT_SCRATCH = Path("/var/tmp")
SYSTEMCTL = "/usr/bin/systemctl"
MAILBOX_UID = 61051
MAILBOX_GID = 61051
MAILBOX = Path("/home/peter/.data")
MAPPED_MAILBOX = Path("/run/conet_node_mailbox/.data")
MOUNT_UNIT = "run-conet_node_mailbox-.data.mount"
SYSTEMD_UNITS = Path("/etc/systemd/system")
NODE_MAILBOX_DROP_IN = "conet-node.service.d/50-ts-mailbox-idmap.conf"
MAILBOX_NAME = re.compile(r"[a-fA-F0-9]{16}(?:\.inflight)?\.json")
STOP_OVERRIDE = Path("/run/systemd/system/conet.service.d/90-conet-node-deploy-no-kill.conf")
STOP_CONTENT = """[Service]
SendSIGKILL=no
TimeoutStopFailureMode=terminate
"""
TS_PROPERTIES = (
    "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "ControlPID",
    "ControlGroup", "Job", "KillMode", "KillSignal", "SendSIGKILL",
    "TimeoutStopFailureMode",
)
CERTBOT_STATE = STATE_DIRECTORY / "certbot-retire.json"
ETC = Path("/etc")
LETSENCRYPT = Path("/etc/letsencrypt")
CRON_CERTBOT = Path("/etc/cron.d/certbot")
CRON_GUARD = re.compile(r"!\s*-d\s+/run/systemd/system")
CERTBOT_TIMER = "certbot.timer"
SNAP = "/usr/bin/snap"
SNAP_SERVICE = "certbot.renew"
SNAP_TIMER = "snap.certbot.renew.timer"
SNAPD_UNITS = ("snapd.socket", "snapd.service")
DPKG = "/usr/bin/dpkg-query"
SS = "/usr/bin/ss"
ENABLED_STATES = ("enabled", "enabled-runtime")
INERT_STATES = ("disabled", "masked", "masked-runtime")
LIVE_REFERENCE = b"letsencrypt/live"
LISTENER_OWNER = "conet-node"
JOURNALD_ETC = Path("/etc/systemd")
JOURNALD_RUN = Path("/run/systemd")
JOURNALD_VENDOR = Path("/usr/lib/systemd")
JOURNAL_STORAGE = Path("/var/log")
JOURNAL_SMALL_BYTES = 20 * 1024 ** 3
JOURNALD_MARKER = "# conet-node journald-limit (scripts/deploy_apt.py); remove with journald-limit --restore\n"
SYSTEM_MAX_USE = re.compile(r"^\s*SystemMaxUse\s*=", re.MULTILINE)
JOURNALCTL = "/usr/bin/journalctl"
SIZE_SCALE = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4, "P": 1024 ** 5}
SCAN_SKIP_DIRS = frozenset({"private"})
SCAN_SKIP_FILES = frozenset({"shadow", "shadow-", "gshadow", "gshadow-"})
SCAN_SKIP_KEYS = re.compile(r"ssh_host_.*_key")
SCAN_MAX_BYTES = 4 * 1024 * 1024
SCAN_FOLLOW_FILE_LINKS = True
RETIREMENT_STEPS = ("certbot-retire", "journald-limit")


class DeploymentError(Exception):
    pass


def probe(*args):
    """Read-only query: return (exit code, stdout) instead of failing on a non-zero exit."""
    try:
        return 0, run(*args, capture=True)
    except subprocess.CalledProcessError as exc:
        return exc.returncode, exc.stdout or ""


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unit_state(unit):
    code, enabled = probe(SYSTEMCTL, "is-enabled", unit)
    enabled = enabled.strip()
    if code == 4 or enabled == "not-found":
        return {"unit": unit, "present": False}
    _, active = probe(SYSTEMCTL, "is-active", unit)
    return {"unit": unit, "present": True, "enabled": enabled, "active": active.strip()}


def timer_verdict(state):
    if not state["present"]:
        return "absent"
    if state["enabled"] in ENABLED_STATES or state["active"] == "active":
        return "residual"
    if state["enabled"] in INERT_STATES and state["active"] in ("inactive", "failed"):
        return "clean"
    return "unknown"


def snapd_reachable():
    """snapd answers through its socket or its service; only systemctl is asked here."""
    return any(probe(SYSTEMCTL, "is-active", unit)[1].strip() == "active" for unit in SNAPD_UNITS)


def snap_service_state():
    if not Path(SNAP).exists():
        return None
    code, _ = probe(SNAP, "list", "certbot")
    if code == 1:
        if snapd_reachable():
            return None
        raise DeploymentError("snapd is not reachable; certbot snap state cannot be verified")
    if code != 0:
        raise DeploymentError("snap certbot state is unavailable")
    code, output = probe(SNAP, "services", SNAP_SERVICE)
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if code != 0 or not rows or len(rows[-1]) < 3 or rows[-1][0] != SNAP_SERVICE:
        raise DeploymentError("snap certbot service state is unavailable")
    return {"service": SNAP_SERVICE, "startup": rows[-1][1], "current": rows[-1][2]}


def snap_verdict(state, timer):
    """Startup and the timer decide. The timer is the unit that runs renewals. 'current' is not used: the oneshot
    service reads inactive while idle (observed on Ubuntu 26.04, test host .15)."""
    if state is None:
        return "absent"
    if state["startup"] == "enabled" or timer_verdict(timer) == "residual":
        return "residual"
    if state["startup"] == "disabled" and timer_verdict(timer) in ("absent", "clean"):
        return "clean"
    return "unknown"


def snap_timer_unclassified(snap, timer):
    """With no certbot snap behind it, a present snap timer must be clean; anything else cannot be classified."""
    return snap is None and timer_verdict(timer) not in ("absent", "clean")


def require_snap_timer_retired(timer):
    if timer_verdict(timer) not in ("absent", "clean"):
        raise DeploymentError(f"{SNAP_TIMER} is still enabled or active after stop; operator review required")


def unit_key(state):
    return (state["present"], state.get("enabled"), state.get("active"))


def require_snap_restored(startup, timer):
    """After a snap restore, read back the snap startup and the snap timer (is-enabled and is-active).
    All must match the record, or the restore is refused and restored_at is not written."""
    state = snap_service_state()
    found = "absent" if state is None else state["startup"]
    if found != startup:
        raise DeploymentError(f"snap {SNAP_SERVICE} startup is {found} after restore; recorded {startup}")
    now = unit_state(SNAP_TIMER)
    if unit_key(now) != unit_key(timer):
        raise DeploymentError(f"{SNAP_TIMER} is {describe_unit(now)} after restore; recorded {describe_unit(timer)}")


def enable_argv(unit, enabled):
    """Replay the recorded enablement exactly: a runtime-only enablement stays runtime-only."""
    if enabled == "enabled":
        return (SYSTEMCTL, "enable", unit)
    if enabled == "enabled-runtime":
        return (SYSTEMCTL, "enable", "--runtime", unit)
    return None


def cron_tasks(text):
    """Logical crontab lines as (first line number, text). Comments and blank lines are dropped; continuations joined."""
    tasks, buffer, first = [], [], 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buffer and (not line or line.startswith("#")):
            continue
        if not buffer:
            first = number
        if line.endswith("\\"):
            buffer.append(line[:-1].rstrip())
            continue
        buffer.append(line)
        tasks.append((first, " ".join(buffer)))
        buffer = []
    if buffer:
        tasks.append((first, " ".join(buffer)))
    return tasks


def cron_state():
    """Each certbot task line must carry the systemd guard on the same logical line. Only line numbers are kept."""
    if not CRON_CERTBOT.is_file():
        return {"present": False}
    tasks = [(number, text) for number, text in cron_tasks(CRON_CERTBOT.read_text()) if "certbot" in text]
    unguarded = [number for number, text in tasks if CRON_GUARD.search(re.sub(r"\s#.*$", "", text)) is None]
    return {"present": True, "tasks": len(tasks), "unguarded_lines": unguarded}


def scan_skipped(path):
    """True for entries that are never opened: links leaving /etc, letsencrypt, private directories,
    shadow and gshadow files, and SSH host keys."""
    real = path.resolve()
    try:
        relative = real.relative_to(ETC.resolve())
    except ValueError:
        return True
    if not relative.parts:
        return True
    names = {path.name, real.name}
    if names & SCAN_SKIP_FILES or any(SCAN_SKIP_KEYS.fullmatch(name) for name in names):
        return True
    return relative.parts[0] == LETSENCRYPT.name or any(part in SCAN_SKIP_DIRS for part in relative.parts[:-1])


def live_references():
    """Names of files under /etc that mention letsencrypt/live, outside /etc/letsencrypt. Names and counts only.

    Every regular file under /etc is read up to SCAN_MAX_BYTES, with links followed only when their target is
    inside /etc. Entries that scan_skipped() rejects are never opened. Contents are compared in memory and are
    never printed or stored. Returns (hits, unreadable, scanned); unreadable includes files over the size cap.
    """
    hits, unreadable, scanned = [], [], 0

    def on_error(error):
        unreadable.append(str(error.filename))

    for dirpath, dirnames, filenames in os.walk(ETC, onerror=on_error):
        here = Path(dirpath)
        dirnames[:] = [name for name in dirnames if here / name != LETSENCRYPT and name not in SCAN_SKIP_DIRS]
        for name in filenames:
            path = here / name
            try:
                if scan_skipped(path) or not path.is_file():
                    continue
                if path.is_symlink() and not SCAN_FOLLOW_FILE_LINKS:
                    continue
                if path.stat().st_size > SCAN_MAX_BYTES:
                    unreadable.append(str(path))
                    continue
                data = path.read_bytes()
            except (OSError, RuntimeError):
                unreadable.append(str(path))
                continue
            scanned += 1
            if LIVE_REFERENCE in data:
                hits.append(str(path))
    return hits, unreadable, scanned


def require_web_listeners():
    code, output = probe(SS, "-H", "-ltnp")
    if code != 0:
        raise DeploymentError("listening sockets are unavailable")
    owners = {"80": set(), "443": set()}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        port = fields[3].rsplit(":", 1)[-1]
        if port not in owners:
            continue
        names = set(re.findall(r'\("([^"]+)"', line))
        if not names:
            raise DeploymentError(f"listener on :{port} has no verifiable owner")
        owners[port] |= names
    if owners["443"] != {LISTENER_OWNER}:
        raise DeploymentError(f":443 must be served only by {LISTENER_OWNER}; found {sorted(owners['443']) or 'none'}")
    if not owners["80"] <= {LISTENER_OWNER}:
        raise DeploymentError(f":80 may be served only by {LISTENER_OWNER}; found {sorted(owners['80'])}")


def renewal_summary():
    """Authenticator and hook counts per lineage; hook text is never returned."""
    summary = []
    for conf in sorted((LETSENCRYPT / "renewal").glob("*.conf")):
        text = conf.read_text()
        match = re.search(r"^\s*authenticator\s*=\s*(\S+)", text, re.MULTILINE)
        summary.append({
            "lineage": conf.stem,
            "authenticator": match[1] if match else "unset",
            "hooks": {kind: len(re.findall(rf"^\s*{kind}_hook\s*=", text, re.MULTILINE))
                      for kind in ("pre", "post", "deploy", "renew")},
        })
    return summary


def certbot_survey():
    """Read-only survey. Raises DeploymentError when a precheck fails; changes nothing."""
    hits, unreadable, scanned = live_references()
    if unreadable:
        raise DeploymentError(
            f"/etc scan is incomplete: {len(unreadable)} entries could not be read or exceed {SCAN_MAX_BYTES} bytes")
    if hits:
        raise DeploymentError("other configuration still references /etc/letsencrypt/live: " + ", ".join(sorted(hits)))
    require_web_listeners()
    cron = cron_state()
    if cron["present"] and cron["unguarded_lines"]:
        lines = ", ".join(str(number) for number in cron["unguarded_lines"])
        raise DeploymentError(f"{CRON_CERTBOT} has certbot task line(s) without the systemd guard, at line(s) {lines}; "
                              "operator review required")
    timer = unit_state(CERTBOT_TIMER)
    snap = snap_service_state()
    snap_timer = unit_state(SNAP_TIMER)
    if snap_timer_unclassified(snap, snap_timer):
        raise DeploymentError(f"{SNAP_TIMER} is present but no certbot snap state exists; cannot be classified")
    verdicts = {CERTBOT_TIMER: timer_verdict(timer), SNAP_SERVICE: snap_verdict(snap, snap_timer)}
    unclear = sorted(name for name, verdict in verdicts.items() if verdict == "unknown")
    if unclear:
        raise DeploymentError("unit state cannot be classified: " + ", ".join(unclear))
    actions = []
    if verdicts[CERTBOT_TIMER] == "residual":
        actions.append({"unit": CERTBOT_TIMER, "before": timer,
                        "command": (SYSTEMCTL, "disable", "--now", CERTBOT_TIMER)})
    if verdicts[SNAP_SERVICE] == "residual":
        actions.append({"unit": SNAP_SERVICE, "before": snap,
                        "command": (SNAP, "stop", "--disable", SNAP_SERVICE)})
    return {"scanned": scanned, "cron": cron, "timer": timer, "snap": snap,
            "snap_timer": snap_timer, "actions": actions}


def describe_unit(state):
    if not state["present"]:
        return "absent"
    return f"enabled={state['enabled']} active={state['active']}"


def describe_snap(state):
    if state is None:
        return "absent"
    return f"startup={state['startup']} current={state['current']}"


def load_certbot_state():
    if not CERTBOT_STATE.exists():
        return None
    try:
        return json.loads(CERTBOT_STATE.read_text())
    except ValueError:
        raise DeploymentError("certbot-retire state file is unreadable") from None


def certbot_retire(action):
    if action == "restore":
        return restore_certbot()
    survey = certbot_survey()
    code, dpkg_output = probe(DPKG, "-W", "-f=${Status}", "certbot")
    installed = "installed" if code == 0 and "install ok installed" in dpkg_output else "not installed"
    print(f"PRECHECK ok: {survey['scanned']} files under /etc scanned, no reference to /etc/letsencrypt/live; "
          f"web listeners owned only by {LISTENER_OWNER}", flush=True)
    print(f"{CERTBOT_TIMER}: {describe_unit(survey['timer'])}", flush=True)
    print(f"snap {SNAP_SERVICE}: {describe_snap(survey['snap'])}", flush=True)
    print(f"{SNAP_TIMER}: {describe_unit(survey['snap_timer'])}", flush=True)
    print(f"deb certbot package: {installed}", flush=True)
    cron = survey["cron"]
    print(f"{CRON_CERTBOT}: "
          + ("present, every certbot task line carries the systemd guard, left unchanged" if cron["present"] else "absent"),
          flush=True)
    for lineage in renewal_summary():
        hooks = " ".join(f"{kind}={count}" for kind, count in lineage["hooks"].items())
        print(f"renewal {lineage['lineage']}: authenticator={lineage['authenticator']} hooks {hooks}", flush=True)
    for item in survey["actions"]:
        print("PLAN " + " ".join(item["command"]), flush=True)
    if action == "check":
        state = "residual" if survey["actions"] else "clean"
        print(f"CERTBOT_RETIRE dry-run state={state} actions={len(survey['actions'])}", flush=True)
        return 3 if survey["actions"] else 0
    if not survey["actions"]:
        print("CERTBOT_RETIRE rc=0 state=clean actions=0", flush=True)
        return 0
    previous = load_certbot_state()
    if previous and previous.get("restored_at"):
        previous = None
    units = {} if previous is None else {item["unit"]: item for item in previous["units"]}
    # The snap timer's before state is what restore replays. It is kept from the earlier record only when that
    # record already held a snap unit; a snap unit that enters the record now takes the state read now.
    had_snap = SNAP_SERVICE in units
    for item in survey["actions"]:
        units.setdefault(item["unit"], {"unit": item["unit"], "before": item["before"]})
    snap_timer_before = previous.get("snap_timer") if had_snap else survey["snap_timer"]
    record = {"schema": 1, "recorded_at": utc_now(),
              "cron": "present, every certbot task line guarded, left unchanged" if cron["present"] else "absent",
              "units": list(units.values()), "snap_timer": snap_timer_before}
    write_receipt(CERTBOT_STATE, record)
    for item in survey["actions"]:
        run(*item["command"])
    after = certbot_survey()
    record["after"] = {"timer": after["timer"], "snap": after["snap"], "snap_timer": after["snap_timer"]}
    write_receipt(CERTBOT_STATE, record)
    print(f"{SNAP_TIMER} after stop: {describe_unit(after['snap_timer'])}", flush=True)
    require_snap_timer_retired(after["snap_timer"])
    if after["actions"]:
        raise DeploymentError("residual certbot unit remains after stop; operator review required")
    record["finished_at"] = utc_now()
    write_receipt(CERTBOT_STATE, record)
    print(f"CERTBOT_RETIRE rc=0 state=retired actions={len(survey['actions'])}", flush=True)
    return 0


def restore_certbot():
    record = load_certbot_state()
    if record is None:
        raise DeploymentError("no recorded certbot-retire state; nothing to restore")
    if record.get("restored_at"):
        print("CERTBOT_RESTORE rc=0 state=already-restored", flush=True)
        return 0
    snap_units = [item for item in record["units"] if item["unit"] == SNAP_SERVICE]
    if snap_units and not (isinstance(record.get("snap_timer"), dict) and "present" in record["snap_timer"]):
        raise DeploymentError("certbot-retire state has no recorded snap timer state; restore refused")
    for item in snap_units:
        recorded_timer = record["snap_timer"]
        if item["before"].get("startup") == "enabled" and not (
                recorded_timer.get("enabled") == "enabled" and recorded_timer.get("active") == "active"):
            raise DeploymentError(
                f"snap {SNAP_SERVICE} was enabled but {SNAP_TIMER} was {describe_unit(recorded_timer)} when recorded; "
                "restore refused before any change")
    for item in record["units"]:
        before = item["before"]
        if item["unit"] == CERTBOT_TIMER:
            enable = enable_argv(CERTBOT_TIMER, before.get("enabled"))
            if enable is not None:
                run(*enable)
            if before.get("active") == "active":
                run(SYSTEMCTL, "start", CERTBOT_TIMER)
        else:
            snap_timer = record["snap_timer"]
            startup = before.get("startup")
            if startup == "enabled":
                run(SNAP, "start", "--enable", SNAP_SERVICE)
            elif snap_timer.get("active") == "active":
                run(SNAP, "start", SNAP_SERVICE)
            require_snap_restored(startup, snap_timer)
    record["restored_at"] = utc_now()
    write_receipt(CERTBOT_STATE, record)
    print(f"CERTBOT_RESTORE rc=0 state=restored units={len(record['units'])}", flush=True)
    return 0


def filesystem_bytes(path):
    return shutil.disk_usage(path).total


def journald_max_use(total_bytes):
    return "300M" if total_bytes <= JOURNAL_SMALL_BYTES else "1G"


def journald_drop_in():
    return JOURNALD_ETC / "journald.conf.d" / "60-conet-node.conf"


def journald_text(max_use):
    return f"{JOURNALD_MARKER}[Journal]\nSystemMaxUse={max_use}\nSystemKeepFree=1G\n"


def journald_roots():
    """Directories searched for an explicit SystemMaxUse; any of them can override the drop-in."""
    return (JOURNALD_ETC, JOURNALD_RUN, JOURNALD_VENDOR)


def parse_disk_usage(output):
    match = re.search(r"take up ([0-9]+(?:\.[0-9]+)?)([KMGTP]?)B?\b", output)
    if match is None:
        raise DeploymentError("journal disk usage output is unreadable")
    return int(float(match[1]) * SIZE_SCALE[match[2]])


def journal_usage_bytes():
    """Current journal disk use as journalctl reports it. Read-only."""
    code, output = probe(JOURNALCTL, "--disk-usage")
    if code != 0:
        raise DeploymentError("journal disk usage is unavailable")
    return parse_disk_usage(output)


def size_bytes(text):
    match = re.fullmatch(r"([0-9]+)([KMGTP]?)", text)
    if match is None:
        raise DeploymentError(f"unsupported size {text}")
    return int(match[1]) * SIZE_SCALE[match[2]]


def format_size(size):
    for unit, scale in (("G", 1024 ** 3), ("M", 1024 ** 2), ("K", 1024)):
        if size >= scale:
            return f"{size / scale:.1f}{unit}"
    return f"{size}B"


def journald_survey():
    drop_in = journald_drop_in()
    max_use = journald_max_use(filesystem_bytes(JOURNAL_STORAGE))
    expected = journald_text(max_use)
    explicit = []
    for root in journald_roots():
        candidates = [root / "journald.conf", *sorted((root / "journald.conf.d").glob("*.conf"))]
        for path in candidates:
            if path != drop_in and path.is_file() and SYSTEM_MAX_USE.search(path.read_text()):
                explicit.append(str(path))
    if drop_in.is_symlink() or (drop_in.exists() and not drop_in.is_file()):
        raise DeploymentError(f"{drop_in} is not a regular file; operator review required")
    written = None
    if drop_in.exists():
        text = drop_in.read_text()
        if not text.startswith(JOURNALD_MARKER):
            raise DeploymentError(f"{drop_in} exists with other content; operator review required")
        value = re.search(r"^SystemMaxUse=(\S+)$", text, re.MULTILINE)
        written = value[1] if value else "unknown"
        state = "present"
    elif explicit:
        state = "explicit"
    else:
        state = "pending"
    survey = {"drop_in": drop_in, "max_use": max_use, "text": expected, "explicit": explicit,
              "state": state, "written": written}
    if state == "pending":
        survey["usage"] = journal_usage_bytes()
    return survey


def journald_limit(action):
    if action == "restore":
        return restore_journald()
    survey = journald_survey()
    if survey["state"] == "present":
        print(f"JOURNALD_LIMIT rc=0 state=present written={survey['written']} "
              f"current_tier={survey['max_use']} changes=0", flush=True)
        return 0
    if survey["state"] == "explicit":
        print(f"JOURNALD_LIMIT rc=0 state=explicit changes=0 explicit={','.join(survey['explicit'])}", flush=True)
        return 0
    usage, cap = survey["usage"], size_bytes(survey["max_use"])
    if action == "check":
        print(f"JOURNALD_LIMIT dry-run state=pending max_use={survey['max_use']} "
              f"current_usage={format_size(usage)} would=write {survey['drop_in']} and restart systemd-journald",
              flush=True)
        if usage > cap:
            print(f"JOURNALD_LIMIT WARNING: max_use={survey['max_use']} is below the current use; after a restart "
                  "journald deletes its oldest archived logs. --apply refuses this host until the owner decides",
                  flush=True)
        return 3
    if usage > cap:
        raise DeploymentError(
            f"journal usage {format_size(usage)} exceeds the new cap {survey['max_use']}; after a restart journald "
            "deletes its oldest archived logs. Refused with no changes; this needs a separate owner decision")
    install_systemd_file(survey["drop_in"], survey["text"])
    run(SYSTEMCTL, "restart", "systemd-journald")
    print(f"JOURNALD_LIMIT rc=0 state=applied max_use={survey['max_use']}", flush=True)
    return 0


def restore_journald():
    drop_in = journald_drop_in()
    if not drop_in.exists():
        print("JOURNALD_RESTORE rc=0 state=absent changes=0", flush=True)
        return 0
    if drop_in.is_symlink() or not drop_in.is_file() or not drop_in.read_text().startswith(JOURNALD_MARKER):
        raise DeploymentError(f"{drop_in} was not written by journald-limit; operator review required")
    drop_in.unlink()
    run(SYSTEMCTL, "restart", "systemd-journald")
    print("JOURNALD_RESTORE rc=0 state=removed", flush=True)
    return 0


def failure_status(step, returncode):
    """Exit status for a failed command. The retirement steps reserve 3 for 'changes pending' in dry-run mode."""
    if step in RETIREMENT_STEPS:
        return 1
    return returncode if returncode > 0 else 1


def run(*args, capture=False, quiet=False, timeout=None, cwd=None):
    env = dict(os.environ, LC_ALL="C", NEEDRESTART_MODE="l", DEBIAN_FRONTEND="noninteractive")
    env.pop("APT_CONFIG", None)
    return subprocess.run(
        args, check=True, text=True, stdin=subprocess.DEVNULL, cwd=cwd, env=env, timeout=timeout,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL if quiet else None,
        stderr=subprocess.DEVNULL if quiet else None,
    ).stdout


def boot_id():
    return str(uuid.UUID(BOOT_ID.read_text().strip()))


def systemd_ts():
    output = run(
        SYSTEMCTL, "show", "--all", "--no-pager", "--property=" + ",".join(TS_PROPERTIES),
        TS_UNIT, capture=True,
    )
    state = dict(line.split("=", 1) for line in output.splitlines())
    if not all(name in state for name in TS_PROPERTIES) or state["LoadState"] != "loaded":
        raise DeploymentError("TS unit state is unavailable")
    return state


def require_rust_idle():
    output = run(
        SYSTEMCTL, "show", "--all", "--no-pager", "--property=" + ",".join(RUST_PROPERTIES),
        *RUST_UNITS, capture=True,
    )
    units = {}
    for block in output.strip().split("\n\n"):
        properties = [line.split("=", 1) for line in block.splitlines()]
        state = dict(properties)
        unit = state.get("Id")
        if unit not in RUST_UNITS or unit in units or len(state) != len(properties):
            raise DeploymentError("Rust unit state is unavailable")
        units[unit] = state
    for unit in RUST_UNITS:
        state = units.get(unit, {})
        if (
            state.get("ActiveState") != "inactive" or state.get("SubState") != "dead"
            or state.get("Job") != "" or state.get("MainPID") != "0" or state.get("ControlPID") != "0"
        ):
            raise DeploymentError(f"{unit} is running, has a pending job or cannot be verified")
        if state.get("LoadState") == "not-found" and state.get("UnitFileState") == "":
            continue
        if state.get("LoadState") == "loaded" and state.get("UnitFileState") in ("disabled", "static"):
            continue
        raise DeploymentError(f"{unit} is enabled or its inactive state cannot be verified")


def require_empty_cgroup(path):
    if not path:
        return
    group = Path(path)
    if not group.is_absolute() or ".." in group.parts or group.name != TS_UNIT:
        raise DeploymentError("TS cgroup path is invalid")
    directory = CGROUP / group.relative_to("/")
    try:
        events = (directory / "cgroup.events").read_text().splitlines()
    except FileNotFoundError:
        if not directory.exists():
            return
        raise DeploymentError("TS cgroup state is unavailable") from None
    if "populated 0" not in events:
        raise DeploymentError("TS cgroup still populated or unavailable")


def require_retired(original_group, state=None):
    if not (CGROUP / "cgroup.controllers").is_file():
        raise DeploymentError("cgroup v2 is required to verify the TS worker tree")
    state = systemd_ts() if state is None else state
    expected = {
        "ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled",
        "MainPID": "0", "ControlPID": "0", "Job": "",
    }
    if any(state[key] != value for key, value in expected.items()):
        raise DeploymentError("TS is not idle, stopped and disabled")
    for path in {original_group, state["ControlGroup"]}:
        require_empty_cgroup(path)


def stop_ts():
    state = systemd_ts()
    if not (CGROUP / "cgroup.controllers").is_file():
        raise DeploymentError("cgroup v2 is required to verify the TS worker tree")
    if state["Job"] or state["ActiveState"] not in ("active", "inactive"):
        raise DeploymentError("TS has a pending job or unknown stop state")
    original_group = state["ControlGroup"]
    if state["ActiveState"] == "active":
        if not original_group or state["MainPID"] == "0":
            raise DeploymentError("running TS worker cgroup is unavailable")
        STOP_OVERRIDE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        try:
            with STOP_OVERRIDE.open("x") as stream:
                stream.write(STOP_CONTENT)
        except FileExistsError:
            if STOP_OVERRIDE.is_symlink() or STOP_OVERRIDE.read_text() != STOP_CONTENT:
                raise DeploymentError("the temporary stop override already exists") from None
        run(SYSTEMCTL, "daemon-reload")
        effective = systemd_ts()
        if any(effective[key] != state[key] for key in ("MainPID", "ControlGroup", "ActiveState", "Job")):
            raise DeploymentError("TS instance changed before stop")
        if not (
            effective["SendSIGKILL"] == "no"
            and effective["TimeoutStopFailureMode"] == "terminate"
            and effective["KillSignal"] in ("15", "SIGTERM")
            and effective["KillMode"] == "control-group"
        ):
            raise DeploymentError("TS effective stop policy does not guarantee ordinary SIGTERM")
        # systemctl show omits empty ExecStop arrays, even with --all. Ask D-Bus for the actual
        # arrays and require an explicit zero count rather than accepting missing readback.
        stop_hooks = run(
            "/usr/bin/busctl", "--system", "get-property", "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/conet_2eservice", "org.freedesktop.systemd1.Service",
            "ExecStop", "ExecStopPost", capture=True,
        )
        if stop_hooks.splitlines() != ["a(sasbttttuii) 0"] * 2:
            raise DeploymentError("TS has stop hooks with unverified side effects")
        # The override stays in /run until reboot, including if a pending stop cannot be observed.
        run(SYSTEMCTL, "stop", TS_UNIT, timeout=300)
    state = systemd_ts()
    if (
        state["ActiveState"] != "inactive" or state["SubState"] != "dead" or
        state["MainPID"] != "0" or state["ControlPID"] != "0" or state["Job"]
    ):
        raise DeploymentError("TS stop did not complete")
    require_empty_cgroup(original_group)
    require_empty_cgroup(state["ControlGroup"])
    run(SYSTEMCTL, "disable", TS_UNIT)
    require_retired(original_group)
    return original_group


def mailbox_preflight(path, expected_ids=None):
    root = path.lstat()
    ids = (root.st_uid, root.st_gid)
    if expected_ids is not None and ids != expected_ids:
        raise DeploymentError("mailbox ownership does not match the expected view")

    def require_owner_mode(entry, directory=False):
        metadata = entry.lstat()
        right_shape = stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode)
        wanted_mode = 0o700 if directory else 0o400
        if (
            not right_shape or (metadata.st_uid, metadata.st_gid) != ids
            or metadata.st_mode & wanted_mode != wanted_mode
        ):
            raise DeploymentError("mailbox metadata is incompatible with in-place writes")

    if not path.is_absolute() or path.name != ".data" or path.resolve(strict=True) != path:
        raise DeploymentError("mailbox must be the exact original .data directory")
    require_owner_mode(path, directory=True)
    for entry in path.iterdir():
        if MAILBOX_NAME.fullmatch(entry.name):
            require_owner_mode(entry)
        elif entry.name == "voice-offers":
            require_owner_mode(entry, directory=True)
            for offer in entry.glob("*.json"):
                require_owner_mode(offer)
    return [root.st_dev, root.st_ino, *ids]


def install_systemd_file(path, text):
    data = text.encode()
    path.parent.mkdir(mode=0o755, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), 0o644)
        os.fsync(stream.fileno())
        try:
            os.link(stream.name, path, follow_symlinks=False)
        except FileExistsError:
            if trusted_file(path) != data:
                raise DeploymentError(f"existing systemd file requires operator review: {path}") from None


def verify_mailbox_mount(source):
    result = mailbox_preflight(MAPPED_MAILBOX, (MAILBOX_UID, MAILBOX_GID))
    if result[:2] != source[:2]:
        raise DeploymentError("the idmapped view is not the original mailbox inode")


def wire_mailbox(source):
    source_uid, source_gid = source[2:]
    if (source_uid, source_gid) == (MAILBOX_UID, MAILBOX_GID):
        if os.path.lexists(SYSTEMD_UNITS / NODE_MAILBOX_DROP_IN):
            raise DeploymentError("an existing mailbox mount override requires operator review")
        return
    if source_uid == 0 or source_gid == 0:
        raise DeploymentError("refusing a mailbox mapping to a root UID or GID")
    install_systemd_file(
        SYSTEMD_UNITS / MOUNT_UNIT,
        f"""[Unit]
Description=CoNET TS mailbox owner mapping
RequiresMountsFor={MAILBOX}

[Mount]
What={MAILBOX}
Where={MAPPED_MAILBOX}
Type=none
Options=bind,nosuid,nodev,noexec,X-mount.idmap=u:{source_uid}:{MAILBOX_UID}:1 g:{source_gid}:{MAILBOX_GID}:1
DirectoryMode=0700
""",
    )
    run(SYSTEMCTL, "daemon-reload")
    settings = run(
        SYSTEMCTL, "show", "--all", "--no-pager",
        "--property=FragmentPath,DropInPaths", MOUNT_UNIT, capture=True,
    )
    expected = {f"FragmentPath={SYSTEMD_UNITS / MOUNT_UNIT}", "DropInPaths="}
    if set(settings.splitlines()) != expected:
        raise DeploymentError("mailbox mount unit has an unexpected effective definition")
    run(SYSTEMCTL, "start", MOUNT_UNIT)
    verify_mailbox_mount(source)
    install_systemd_file(
        SYSTEMD_UNITS / NODE_MAILBOX_DROP_IN,
        f"""[Unit]
Requires={MOUNT_UNIT}
After={MOUNT_UNIT}

[Service]
BindPaths=
BindPaths={MAPPED_MAILBOX}:/run/conet-node/ts-mailbox:norbind
""",
    )
    run(SYSTEMCTL, "daemon-reload")


def trusted_file(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise DeploymentError("file must be a root-owned regular file without group or other write")
    return path.read_bytes()


def source_digest(path):
    if path.parent != APT_SOURCES or path.suffix not in (".list", ".sources"):
        raise DeploymentError("choose one registered APT source from /etc/apt/sources.list.d")
    data = trusted_file(path)
    text = "\n".join(line for line in data.decode().strip().splitlines() if not line.lstrip().startswith("#"))
    if path.suffix == ".sources":
        fields = {}
        for line in text.strip().splitlines():
            key, value = line.split(":", 1)
            key = key.lower()
            if key in fields:
                raise DeploymentError("APT source must contain one deb entry")
            fields[key] = value.strip()
        if fields.keys() - {"types", "uris", "suites", "components", "architectures", "signed-by", "enabled"}:
            raise DeploymentError("APT source contains unsupported overrides")
        if fields.get("types") != "deb" or len(fields.get("uris", "").split()) != 1 or fields.get("enabled", "yes") != "yes":
            raise DeploymentError("APT source must contain one deb entry")
        uri = fields["uris"]
        keyring = fields.get("signed-by", "")
    else:
        match = re.fullmatch(r"deb\s+\[([^\]]+)\]\s+(\S+)\s+[^\n]+", text)
        if not match:
            raise DeploymentError("APT source must contain one deb entry")
        options = dict(option.split("=", 1) for option in shlex.split(match[1]))
        if options.keys() - {"signed-by", "arch"}:
            raise DeploymentError("APT source contains unsupported overrides")
        uri = match[2]
        keyring = options.get("signed-by", "")
    url = urlsplit(uri)
    if url.scheme not in ("https", "http") or not url.hostname or url.username is not None:
        raise DeploymentError("APT source must be a signed network repository")
    keyring = Path(keyring)
    if not keyring.is_absolute():
        raise DeploymentError("APT source needs a dedicated Signed-By keyring")
    return [hashlib.sha256(data).hexdigest(), hashlib.sha256(trusted_file(keyring)).hexdigest()]


def write_receipt(path, receipt):
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(receipt, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def prepare(args, path):
    operator = pwd.getpwnam(args.operator)
    if operator.pw_uid == 0 or not Path(operator.pw_dir).is_absolute():
        raise DeploymentError("choose the target host's non-root operations account")
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+:~\-]*", args.version):
        raise DeploymentError("provide a fixed Debian package version")
    before = boot_id()
    hashes = source_digest(args.source)
    mailbox = mailbox_preflight(MAILBOX)
    receipt = {
        "stage": "preparing", "boot_id": before, "source": str(args.source),
        "source_hashes": hashes, "mailbox": mailbox, "version": args.version,
    }
    require_rust_idle()
    write_receipt(path, receipt)
    receipt["ts_cgroup"] = stop_ts()
    print("TS_STOP_DISABLE rc=0", flush=True)
    home = Path(operator.pw_dir)
    run("/usr/sbin/runuser", "-u", operator.pw_name, "--", str(home / ".sh/upgrade.sh"), cwd=home, quiet=True)
    if boot_id() != before:
        raise DeploymentError("upgrade did not complete within the recorded boot")
    require_retired(receipt["ts_cgroup"])
    receipt.update(stage="upgraded", upgrade_rc=0)
    write_receipt(path, receipt)
    print(f"OS_UPGRADE rc=0 boot_id={before}", flush=True)


def reboot(path, receipt):
    before = boot_id()
    if receipt["stage"] != "upgraded" or receipt.get("upgrade_rc") != 0 or receipt["boot_id"] != before:
        raise DeploymentError("no completed OS upgrade in this boot")
    require_retired(receipt["ts_cgroup"])
    require_rust_idle()
    run(SYSTEMCTL, "reboot", "--when=+1min")
    receipt["stage"] = "reboot_requested"
    write_receipt(path, receipt)
    print(f"REBOOT_REQUEST rc=0 boot_id={before}", flush=True)


def install(path, receipt):
    after = boot_id()
    if receipt["stage"] != "reboot_requested" or receipt.get("upgrade_rc") != 0 or receipt["boot_id"] == after:
        raise DeploymentError("a successful OS upgrade and a confirmed new boot are required")
    source = Path(receipt["source"])
    require_retired(receipt["ts_cgroup"])
    require_rust_idle()
    mailbox = mailbox_preflight(MAILBOX)
    if mailbox != receipt["mailbox"]:
        raise DeploymentError("original mailbox directory changed since preparation")
    if source_digest(source) != receipt["source_hashes"]:
        raise DeploymentError("APT source or keyring changed since preparation")
    with tempfile.TemporaryDirectory(prefix="conet-node-apt-", dir=APT_SCRATCH) as scratch_dir:
        scratch = Path(scratch_dir)
        scratch.chmod(0o755)
        for name in ("lists", "archives"):
            (scratch / name).mkdir(mode=0o755)
        apt = (
            "/usr/bin/apt-get", "-o", f"Dir::Etc::sourcelist={source}",
            "-o", "Dir::Etc::sourceparts=-", "-o", f"Dir::State::lists={scratch / 'lists'}",
            "-o", f"Dir::Cache::archives={scratch / 'archives'}", "-o", "APT::Update::Error-Mode=any",
            "-o", "Acquire::AllowInsecureRepositories=false",
            "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
            "-o", "APT::Get::AllowUnauthenticated=false",
        )
        run(*apt, "update")
        require_retired(receipt["ts_cgroup"])
        if source_digest(source) != receipt["source_hashes"]:
            raise DeploymentError("APT source or keyring changed during update")
        wire_mailbox(mailbox)
        require_retired(receipt["ts_cgroup"])
        require_rust_idle()
        run(*apt, "--yes", "--no-install-recommends", "--no-remove", "--reinstall",
            "install", f"conet-node={receipt['version']}")
    installed = run(
        "/usr/bin/dpkg-query", "-W", "-f=${Status} ${Version}", "conet-node", capture=True,
    )
    if installed != f"install ok installed {receipt['version']}":
        raise DeploymentError("installed package does not match the selected version")
    require_retired(receipt["ts_cgroup"])
    receipt.update(stage="installed", install_boot_id=after, apt_rc=0)
    write_receipt(path, receipt)
    print(f"APT_INSTALL rc=0 boot_id={after} version={receipt['version']}", flush=True)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="step", required=True)
    options = commands.add_parser("prepare", help="retire TS and run the OS upgrade")
    options.add_argument("--operator", required=True)
    options.add_argument("--source", required=True, type=Path)
    options.add_argument("--version", required=True)
    commands.add_parser("reboot", help="schedule an ordinary reboot after a completed upgrade")
    commands.add_parser("install", help="verify the new boot and install the signed package")
    for name, text in (
        ("certbot-retire", "stop and disable residual certbot renewal (dry-run unless --apply)"),
        ("journald-limit", "cap journald disk use with a drop-in (dry-run unless --apply)"),
    ):
        step = commands.add_parser(name, help=text)
        mode = step.add_mutually_exclusive_group()
        mode.add_argument("--check", dest="action", action="store_const", const="check",
                          help="print what would change; change nothing (default)")
        mode.add_argument("--apply", dest="action", action="store_const", const="apply")
        mode.add_argument("--restore", dest="action", action="store_const", const="restore")
        step.set_defaults(action="check")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("run as root on the target Linux host")
    try:
        STATE_DIRECTORY.mkdir(mode=0o700, exist_ok=True)
        metadata = STATE_DIRECTORY.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise DeploymentError("deployment state directory must be private and root-owned")
        path = STATE_DIRECTORY / "receipt.json"
        with (STATE_DIRECTORY / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.step == "prepare":
                prepare(args, path)
            elif args.step == "certbot-retire":
                return certbot_retire(args.action)
            elif args.step == "journald-limit":
                return journald_limit(args.action)
            else:
                receipt = json.loads(path.read_text())
                operation = reboot if args.step == "reboot" else install
                operation(path, receipt)
    except subprocess.CalledProcessError as exc:
        print(f"{args.step}: {Path(exc.cmd[0]).name} rc={exc.returncode}", file=sys.stderr)
        return failure_status(args.step, exc.returncode)
    except (DeploymentError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"{args.step}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
