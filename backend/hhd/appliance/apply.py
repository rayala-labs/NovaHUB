"""Privileged, transactional application of immutable first-boot render plans."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
from typing import Callable, Sequence

from .render import (
    FirstBootRenderPlan,
    NETWORKMANAGER_KEYFILE_MODE,
    NETWORKMANAGER_KEYFILE_PATH,
)
from .vmware import _run_bounded


CHRONY_CONFIG_PATH = "/etc/chrony.d/nova-hub.conf"
STATE_DIRECTORY_PATH = "/var/lib/nova-hub-firstboot"
COMPLETION_MARKER_PATH = f"{STATE_DIRECTORY_PATH}/complete"
BACKUP_DIRECTORY_PATH = f"{STATE_DIRECTORY_PATH}/backups"
MAX_FILE_BYTES = 64 * 1024
COMMAND_TIMEOUT_SECONDS = 30.0

_NETWORK_CONNECTION_NAME = "nova-hub"
_NMCLI = "/usr/bin/nmcli"
_HOSTNAMECTL = "/usr/bin/hostnamectl"
_TIMEDATECTL = "/usr/bin/timedatectl"
_SYSTEMCTL = "/usr/bin/systemctl"
_FIREWALL_CMD = "/usr/bin/firewall-cmd"
_CHRONY_LINE_RE = re.compile(
    r"^server (?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|"
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}) iburst$"
)

Runner = Callable[[Sequence[str], float], object]
IdentityLookup = Callable[[str], int]
ActiveConnectionLookup = Callable[[str], str | None]
FirewallStateLookup = Callable[[str], tuple[str, bool]]
MetadataSetter = Callable[[int, int, int, int], None]
DirectoryMetadataSetter = Callable[[Path, int, int, int], None]
DirectoryFsync = Callable[[Path], None]


class FirstBootApplyError(RuntimeError):
    """Raised when a first-boot plan cannot be safely applied."""


@dataclass(frozen=True)
class FirstBootApplyResult:
    """Result of applying a plan."""

    completed: bool
    changed: bool


@dataclass(frozen=True)
class _PriorFile:
    path: Path
    existed: bool
    content: bytes | None
    mode: int | None
    uid: int | None
    gid: int | None


@dataclass(frozen=True)
class _PlannedFile:
    path: Path
    content: bytes
    mode: int
    uid: int
    gid: int


def _default_runner(argv: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        shell=False,
        check=True,
        timeout=timeout,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _default_euid() -> int:
    getter = getattr(os, "geteuid", None)
    return getter() if getter is not None else -1


def _default_firewall_state(interface_name: str) -> tuple[str, bool]:
    zone_result = _run_bounded(
        [_FIREWALL_CMD, f"--get-zone-of-interface={interface_name}"],
        COMMAND_TIMEOUT_SECONDS,
        128,
    )
    if zone_result.returncode:
        raise FirstBootApplyError("Could not resolve the appliance firewall zone.")
    try:
        zone = zone_result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise FirstBootApplyError("Firewalld returned an invalid zone.") from None
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", zone):
        raise FirstBootApplyError("Firewalld returned an invalid zone.")
    result = subprocess.run(
        [_FIREWALL_CMD, "--permanent", f"--zone={zone}", "--query-service=nova-hub"],
        shell=False,
        check=False,
        timeout=COMMAND_TIMEOUT_SECONDS,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode not in (0, 1):
        raise FirstBootApplyError("Could not query the Nova Hub firewall service.")
    return zone, result.returncode == 0


def _default_active_connection(interface_name: str) -> str | None:
    argv = [_NMCLI, "-g", "GENERAL.CONNECTION", "device", "show", interface_name]
    result = _run_bounded(argv, COMMAND_TIMEOUT_SECONDS, 1024)
    if result.returncode:
        raise FirstBootApplyError("Could not read the active NetworkManager connection.")
    try:
        name = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise FirstBootApplyError("NetworkManager returned an invalid connection name.") from None
    if not name or name == "--":
        return None
    if len(name) > 128 or any(ord(character) < 32 or ord(character) == 127 for character in name):
        raise FirstBootApplyError("NetworkManager returned an invalid connection name.")
    return name


def _default_user_lookup(name: str) -> int:
    import pwd

    return pwd.getpwnam(name).pw_uid


def _default_group_lookup(name: str) -> int:
    import grp

    return grp.getgrnam(name).gr_gid


def _default_metadata_setter(fd: int, uid: int, gid: int, mode: int) -> None:
    os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


def _default_directory_metadata_setter(
    path: Path, uid: int, gid: int, mode: int
) -> None:
    os.chown(path, uid, gid, follow_symlinks=False)
    os.chmod(path, mode, follow_symlinks=False)


def _default_directory_fsync(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _rooted(root: Path, absolute_path: str) -> Path:
    if not absolute_path.startswith("/") or "\x00" in absolute_path:
        raise FirstBootApplyError("Applicator paths must be absolute.")
    return root.joinpath(*Path(absolute_path).parts[1:])


def _ensure_private_directory(
    path: Path,
    *,
    uid: int,
    gid: int,
    directory_metadata_setter: DirectoryMetadataSetter,
) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise FirstBootApplyError(f"Unsafe directory: {path}")
    directory_metadata_setter(path, uid, gid, 0o700)


def _check_parent_chain(root: Path, parent: Path) -> None:
    try:
        relative = parent.relative_to(root)
    except ValueError:
        raise FirstBootApplyError("Target escaped the configured filesystem root.") from None
    current = root
    if current.exists():
        root_info = current.lstat()
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise FirstBootApplyError("Unsafe filesystem root.")
    for part in relative.parts:
        current = current / part
        if not current.exists():
            continue
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise FirstBootApplyError(f"Unsafe target parent: {current}")


def _inspect_target(path: Path) -> _PriorFile:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return _PriorFile(path, False, None, None, None, None)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise FirstBootApplyError(f"Existing target is not a regular file: {path}")
    content = path.read_bytes()
    if len(content) > MAX_FILE_BYTES:
        raise FirstBootApplyError(f"Existing target is too large to back up: {path}")
    return _PriorFile(
        path=path,
        existed=True,
        content=content,
        mode=stat.S_IMODE(info.st_mode),
        uid=info.st_uid,
        gid=info.st_gid,
    )


def _stage(
    planned: _PlannedFile,
    *,
    metadata_setter: MetadataSetter,
) -> Path:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{planned.path.name}.",
        suffix=".tmp",
        dir=planned.path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(planned.content)
            stream.flush()
            metadata_setter(stream.fileno(), planned.uid, planned.gid, planned.mode)
            os.fsync(stream.fileno())
        return temporary
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _replace_from_bytes(
    path: Path,
    content: bytes,
    *,
    uid: int,
    gid: int,
    mode: int,
    metadata_setter: MetadataSetter,
    directory_fsync: DirectoryFsync,
) -> None:
    temporary = _stage(
        _PlannedFile(path, content, mode, uid, gid),
        metadata_setter=metadata_setter,
    )
    try:
        os.replace(temporary, path)
        directory_fsync(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _validate_plan(plan: FirstBootRenderPlan) -> tuple[bytes, bytes]:
    if not isinstance(plan, FirstBootRenderPlan):
        raise FirstBootApplyError("Expected FirstBootRenderPlan.")
    keyfile = plan.networkmanager_keyfile
    if not isinstance(plan.interface_name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", plan.interface_name):
        raise FirstBootApplyError("Network interface is invalid.")
    if (
        keyfile.path != NETWORKMANAGER_KEYFILE_PATH
        or keyfile.mode != NETWORKMANAGER_KEYFILE_MODE
        or keyfile.owner != "root"
        or keyfile.group != "root"
    ):
        raise FirstBootApplyError("NetworkManager target metadata is not allowlisted.")
    if not isinstance(keyfile.content, str):
        raise FirstBootApplyError("NetworkManager content must be text.")
    if not isinstance(plan.chrony_server_lines, tuple) or any(
        not isinstance(line, str) or not _CHRONY_LINE_RE.fullmatch(line)
        for line in plan.chrony_server_lines
    ):
        raise FirstBootApplyError("Chrony lines are invalid.")
    for value, label in ((plan.hostname, "hostname"), (plan.timezone, "timezone")):
        if value is not None and (
            not isinstance(value, str)
            or not value
            or len(value) > 253
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise FirstBootApplyError(f"Invalid {label}.")

    keyfile_bytes = keyfile.content.encode("utf-8")
    chrony_bytes = (
        ("\n".join(plan.chrony_server_lines) + "\n").encode("ascii")
        if plan.chrony_server_lines
        else b""
    )
    if max(len(keyfile_bytes), len(chrony_bytes)) > MAX_FILE_BYTES:
        raise FirstBootApplyError("Rendered first-boot file is too large.")
    return keyfile_bytes, chrony_bytes


def _local_timezone(root: Path) -> str | None:
    localtime = _rooted(root, "/etc/localtime")
    zoneinfo = _rooted(root, "/usr/share/zoneinfo")
    try:
        resolved = localtime.resolve(strict=True)
        return resolved.relative_to(zoneinfo.resolve(strict=True)).as_posix()
    except (FileNotFoundError, RuntimeError, ValueError):
        return None


def apply_first_boot(
    plan: FirstBootRenderPlan,
    *,
    root: Path | str = Path("/"),
    runner: Runner = _default_runner,
    euid: Callable[[], int] = _default_euid,
    user_lookup: IdentityLookup = _default_user_lookup,
    group_lookup: IdentityLookup = _default_group_lookup,
    hostname_lookup: Callable[[], str] = socket.gethostname,
    timezone_lookup: Callable[[Path], str | None] = _local_timezone,
    active_connection_lookup: ActiveConnectionLookup = _default_active_connection,
    firewall_state_lookup: FirewallStateLookup = _default_firewall_state,
    metadata_setter: MetadataSetter = _default_metadata_setter,
    directory_metadata_setter: DirectoryMetadataSetter = (
        _default_directory_metadata_setter
    ),
    directory_fsync: DirectoryFsync = _default_directory_fsync,
    command_timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> FirstBootApplyResult:
    """Apply one validated render plan transactionally; never accepts raw properties."""
    if euid() != 0:
        raise FirstBootApplyError("First-boot application requires root.")
    if not callable(runner) or command_timeout <= 0:
        raise FirstBootApplyError("Invalid command runner configuration.")

    root_path = Path(root).resolve()
    marker = _rooted(root_path, COMPLETION_MARKER_PATH)
    _check_parent_chain(root_path, marker.parent)
    if marker.exists() or marker.is_symlink():
        marker_info = marker.lstat()
        if stat.S_ISLNK(marker_info.st_mode) or not stat.S_ISREG(marker_info.st_mode):
            raise FirstBootApplyError("Completion marker is not a regular file.")
        if marker.read_bytes() != b"complete\n":
            raise FirstBootApplyError("Completion marker is invalid.")
        return FirstBootApplyResult(completed=True, changed=False)

    keyfile_content, chrony_content = _validate_plan(plan)
    uid = user_lookup("root")
    gid = group_lookup("root")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise FirstBootApplyError("Invalid root user identity.")
    if isinstance(gid, bool) or not isinstance(gid, int) or gid < 0:
        raise FirstBootApplyError("Invalid root group identity.")

    target_specs = (
        (NETWORKMANAGER_KEYFILE_PATH, keyfile_content, NETWORKMANAGER_KEYFILE_MODE),
        (CHRONY_CONFIG_PATH, chrony_content, 0o644),
    )
    planned_files: list[_PlannedFile] = []
    prior_files: list[_PriorFile] = []
    for target_path, content, mode in target_specs:
        target = _rooted(root_path, target_path)
        _check_parent_chain(root_path, target.parent)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        _check_parent_chain(root_path, target.parent)
        planned_files.append(_PlannedFile(target, content, mode, uid, gid))
        prior_files.append(_inspect_target(target))

    state_directory = _rooted(root_path, STATE_DIRECTORY_PATH)
    _check_parent_chain(root_path, state_directory.parent)
    _ensure_private_directory(
        state_directory,
        uid=uid,
        gid=gid,
        directory_metadata_setter=directory_metadata_setter,
    )
    backup_directory = _rooted(root_path, BACKUP_DIRECTORY_PATH)
    _ensure_private_directory(
        backup_directory,
        uid=uid,
        gid=gid,
        directory_metadata_setter=directory_metadata_setter,
    )
    for prior in prior_files:
        if prior.existed:
            backup = backup_directory / f"{prior.path.name}.bak"
            existing_backup = _inspect_target(backup)
            del existing_backup
            _replace_from_bytes(
                backup,
                prior.content or b"",
                uid=uid,
                gid=gid,
                mode=0o600,
                metadata_setter=metadata_setter,
                directory_fsync=directory_fsync,
            )

    old_hostname = hostname_lookup() if plan.hostname is not None else None
    old_timezone = timezone_lookup(root_path) if plan.timezone is not None else None
    old_connection = active_connection_lookup(plan.interface_name)
    staged: list[tuple[_PlannedFile, Path]] = []
    try:
        for planned in planned_files:
            staged.append(
                (planned, _stage(planned, metadata_setter=metadata_setter))
            )
    except BaseException:
        for _, temporary in staged:
            temporary.unlink(missing_ok=True)
        raise

    firewall_added = False
    firewall_zone: str | None = None
    replaced = False
    try:
        for planned, temporary in staged:
            os.replace(temporary, planned.path)
            replaced = True
            directory_fsync(planned.path.parent)

        activation_commands: list[tuple[str, ...]] = [
            (_NMCLI, "connection", "reload"),
            (_NMCLI, "connection", "up", _NETWORK_CONNECTION_NAME),
        ]
        if plan.hostname is not None:
            activation_commands.append(
                (_HOSTNAMECTL, "set-hostname", plan.hostname)
            )
        if plan.timezone is not None:
            activation_commands.append(
                (_TIMEDATECTL, "set-timezone", plan.timezone)
            )
        activation_commands.append(
            (_SYSTEMCTL, "reload-or-restart", "chronyd.service")
        )
        for command in activation_commands:
            runner(command, command_timeout)
        firewall_zone, firewall_was_enabled = firewall_state_lookup(plan.interface_name)
        if (
            not isinstance(firewall_zone, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", firewall_zone)
            or not isinstance(firewall_was_enabled, bool)
        ):
            raise FirstBootApplyError("Firewall state is invalid.")
        if not firewall_was_enabled:
            add_firewall = (
                _FIREWALL_CMD,
                "--permanent",
                f"--zone={firewall_zone}",
                "--add-service=nova-hub",
            )
            runner(add_firewall, command_timeout)
            firewall_added = True
            runner((_FIREWALL_CMD, "--reload"), command_timeout)

        _replace_from_bytes(
            marker,
            b"complete\n",
            uid=uid,
            gid=gid,
            mode=0o600,
            metadata_setter=metadata_setter,
            directory_fsync=directory_fsync,
        )
        return FirstBootApplyResult(completed=True, changed=True)
    except BaseException as error:
        rollback_errors: list[BaseException] = []
        if replaced:
            for prior in prior_files:
                try:
                    if prior.existed:
                        _replace_from_bytes(
                            prior.path,
                            prior.content or b"",
                            uid=prior.uid if prior.uid is not None else uid,
                            gid=prior.gid if prior.gid is not None else gid,
                            mode=prior.mode if prior.mode is not None else 0o600,
                            metadata_setter=metadata_setter,
                            directory_fsync=directory_fsync,
                        )
                    else:
                        prior.path.unlink(missing_ok=True)
                        directory_fsync(prior.path.parent)
                except BaseException as rollback_error:
                    rollback_errors.append(rollback_error)

            recovery_commands: list[tuple[str, ...]] = []
            if plan.hostname is not None and old_hostname:
                recovery_commands.append(
                    (_HOSTNAMECTL, "set-hostname", old_hostname)
                )
            if plan.timezone is not None and old_timezone:
                recovery_commands.append(
                    (_TIMEDATECTL, "set-timezone", old_timezone)
                )
            recovery_commands.extend(
                (
                    (_NMCLI, "connection", "reload"),
                    (_SYSTEMCTL, "reload-or-restart", "chronyd.service"),
                )
            )
            recovery_commands.insert(
                -1,
                (_NMCLI, "connection", "up", old_connection)
                if old_connection
                else (_NMCLI, "device", "connect", plan.interface_name),
            )
            if firewall_added and firewall_zone is not None:
                recovery_commands.extend(
                    (
                        (
                            _FIREWALL_CMD,
                            "--permanent",
                            f"--zone={firewall_zone}",
                            "--remove-service=nova-hub",
                        ),
                        (_FIREWALL_CMD, "--reload"),
                    )
                )
            for command in recovery_commands:
                try:
                    runner(command, command_timeout)
                except BaseException as rollback_error:
                    rollback_errors.append(rollback_error)
        detail = (
            f"; {len(rollback_errors)} rollback operation(s) also failed"
            if rollback_errors
            else ""
        )
        raise FirstBootApplyError(f"First-boot activation failed{detail}.") from error
    finally:
        for _, temporary in staged:
            temporary.unlink(missing_ok=True)
