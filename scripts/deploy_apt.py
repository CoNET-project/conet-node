#!/usr/bin/env python3
"""Retire the managed TS node, record an OS upgrade and install from signed APT on this host."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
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


class DeploymentError(Exception):
    pass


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
        raise DeploymentError("APT source or its public keyring is not root-managed")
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="step", required=True)
    options = commands.add_parser("prepare", help="retire TS and run the OS upgrade")
    options.add_argument("--operator", required=True)
    options.add_argument("--source", required=True, type=Path)
    options.add_argument("--version", required=True)
    commands.add_parser("reboot", help="schedule an ordinary reboot after a completed upgrade")
    commands.add_parser("install", help="verify the new boot and install the signed package")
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
            else:
                receipt = json.loads(path.read_text())
                operation = reboot if args.step == "reboot" else install
                operation(path, receipt)
    except subprocess.CalledProcessError as exc:
        print(f"{args.step}: {Path(exc.cmd[0]).name} rc={exc.returncode}", file=sys.stderr)
        return exc.returncode if exc.returncode > 0 else 1
    except (DeploymentError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"{args.step}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
