"""Private desktop services for a native VPN client that needs NetworkManager."""

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import functools
import hashlib
from html import escape
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
RUNTIME = "/run/vpndock"
SYSTEM_BUS = "/run/dbus/system_bus_socket"
SESSION_BUS = f"{RUNTIME}/bus"
HOME = f"{RUNTIME}/home"
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DCONF_PATH = SYSTEM_PATH + ":/usr/libexec:/usr/lib/dconf:/usr/lib/x86_64-linux-gnu:/usr/lib/aarch64-linux-gnu"
DESKTOP_TOOLS = ("dbus-daemon", "dbus-send", "NetworkManager", "nmcli")
NM_BRIDGE = "vpndock-br0"
NM_VETH_PORT = "vpndock-nm0"
NM_VETH_PEER = "vpndock-nm1"
NM_BRIDGE_CIDR = "198.51.100.5/30"
NM_BRIDGE_IP = "198.51.100.5"
NM_PEER_CIDR = "198.51.100.6/30"
NM_PEER_IP = "198.51.100.6"
NM_UPLINK_METRIC = "60000"
NM_FORWARD_TABLE = "199"
NM_FORWARD_PREF = "100"
NM_INTERNAL_INTERFACES = frozenset({NM_BRIDGE, NM_VETH_PORT, NM_VETH_PEER})
_NM_VPN_PLUGIN_DIRS = ("/usr/lib/NetworkManager/VPN", "/lib/NetworkManager/VPN")
_NM_VPN_LIB_DIRS = (
    "/usr/lib64/NetworkManager",
    "/usr/lib/NetworkManager",
    "/usr/lib/x86_64-linux-gnu/NetworkManager",
    "/usr/lib/aarch64-linux-gnu/NetworkManager",
)
_MAX_NM_PLUGIN_SPEC_BYTES = 1024 * 1024
_MAX_NM_PLUGIN_LIB_BYTES = 16 * 1024 * 1024
_PROTON_EXECUTABLES = frozenset({"protonvpn-app", "protonvpn", "protonvpn-cli", "proton-vpn-gtk-app"})
_NORDVPN_EXECUTABLES = frozenset({"nordvpn-gui", "nordvpn"})
_SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish"})
_TERMINAL_EMULATORS = frozenset({
    "konsole", "kitty", "ptyxis", "foot", "alacritty",
    "kgx", "gnome-terminal", "xfce4-terminal", "wezterm", "xterm",
})
_ICON_ALIASES = {
    "lantern": ("org.getlantern.lantern", "Lantern", "lantern"),
    "nordvpn-gui": ("com.nordvpn.nordvpn-gui", "NordVPN", "nordvpn-gui"),
}
_GTK_APPEARANCE_KEYS = frozenset({
    "gtk-icon-theme-name",
    "gtk-cursor-theme-name",
    "gtk-cursor-theme-size",
    "gtk-application-prefer-dark-theme",
    "gtk-font-name",
})
_X11_DISPLAY = re.compile(r"^(?:unix)?:([0-9]+)(?:\.([0-9]+))?$")
_XAUTH_FAMILY_LOCAL = 0x0100
_XAUTH_FAMILY_WILD = 0xFFFF
_MAX_XAUTH_BYTES = 64 * 1024
_PORTABLE_OVERLAY_APPS = frozenset({
    "v2rayn",
    "throne",
    "nekoray",
    "nekobox",
    "hiddify",
    "hiddifynext",
    "clash-verge",
    "clash-verge-rev",
    "flclash",
    "mihomo-party",
    "clash-nyanpasu",
    "qv2ray",
})


class DesktopError(RuntimeError):
    pass


@dataclass(frozen=True)
class DesktopDependencies:
    wayland: Path | None
    tools: dict[str, str]
    x11_socket: Path | None = None
    x11_display: str | None = None
    x11_authority: Path | None = None


def _private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise DesktopError("The VPN Dock private directories must be owned by your account with mode 0700.")
    return path


def _owner_file(path, flags):
    fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise DesktopError("The VPN Dock private files must be private regular files with mode 0600.")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _xdg_dir(variable, fallback):
    configured = Path(os.environ.get(variable) or "")
    if not configured.is_absolute():
        configured = fallback
    return configured.resolve()


@contextmanager
def _locked_client_dir(kind, executable, busy_message):
    configured = _xdg_dir("XDG_CONFIG_HOME", Path.home() / ".config")
    configured.mkdir(parents=True, exist_ok=True)
    root = _private_directory(_private_directory(configured / "vpndock") / kind)
    identity = hashlib.sha256(os.fsencode(Path(executable).resolve())).hexdigest()
    client = _private_directory(root / identity)
    with os.fdopen(_owner_file(client / "lock", os.O_CREAT | os.O_RDWR), "r+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise DesktopError(busy_message) from error
        yield root, client


@dataclass(frozen=True)
class DesktopKeyring:
    root: Path
    data: Path
    unlock_file: Path

    def unlock_pipe(self):
        with os.fdopen(_owner_file(self.unlock_file, os.O_RDONLY), "rb") as source:
            password = source.read(65)
        if not re.fullmatch(rb"[0-9a-f]{64}", password):
            raise DesktopError("The private keyring unlock record is invalid.")
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(write_fd, "wb") as writer:
                writer.write(password)
        except BaseException:
            os.close(read_fd)
            raise
        return os.fdopen(read_fd, "rb", buffering=0)


@dataclass(frozen=True)
class DesktopProfile:
    root: Path
    client: Path
    config: Path
    data: Path
    state: Path
    system: Path
    cache: Path
    machine_id: Path


def _ensure_profile_machine_id(path):
    try:
        fd = _owner_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        _read_profile_machine_id(path)
        return path
    with os.fdopen(fd, "wb") as stream:
        stream.write((secrets.token_hex(16) + "\n").encode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())
    return path


def _read_profile_machine_id(path):
    with os.fdopen(_owner_file(path, os.O_RDONLY), "rb") as stream:
        raw = stream.read(65)
    stripped = raw.rstrip(b"\n")
    if not re.fullmatch(rb"[0-9a-f]{32}", stripped):
        raise DesktopError("The private desktop machine-id record is invalid.")
    return stripped.decode("ascii") + "\n"


@contextmanager
def desktop_keyring(executable):
    """Reserve a keyring for this executable without sharing the host secret store."""
    if not shutil.which("gnome-keyring-daemon", path=SYSTEM_PATH):
        yield None
        return
    with _locked_client_dir(
        "keyrings", executable,
        "This application's private keyring is in use by another VPN Dock session.",
    ) as (root, client):
        data = _private_directory(client / "store")
        unlock = client / "unlock"
        try:
            fd = _owner_file(unlock, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as file:
                file.write(secrets.token_hex(32).encode("ascii"))
                file.flush()
                os.fsync(file.fileno())
        yield DesktopKeyring(root, data, unlock)


@contextmanager
def desktop_profile(executable):
    """Reserve persistent isolated user and daemon state directories for this executable."""
    with _locked_client_dir(
        "profiles", executable,
        "This application's private profile is in use by another VPN Dock session.",
    ) as (root, client):
        config = _private_directory(client / "config")
        data = _private_directory(client / "data")
        _private_directory(data / "keyrings")
        state = _private_directory(client / "state")
        system = _private_directory(client / "system")
        cache = _private_directory(client / "cache")
        machine_id = _ensure_profile_machine_id(client / "machine-id")
        yield DesktopProfile(root, client, config, data, state, system, cache, machine_id)


def _executable_names(executable):
    if not executable:
        return set()
    path = Path(executable)
    names = {path.name}
    try:
        names.add(path.resolve(strict=True).name)
    except OSError:
        pass
    return {name for name in names if name}


_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)


def _unwrap_env_prefix(args):
    if not args or Path(args[0]).name != "env":
        return list(args)
    for index, token in enumerate(args[1:], 1):
        if token == "--":
            return list(args[index + 1:])
        if token in ("-i", "--ignore-environment") or _ENV_ASSIGNMENT.fullmatch(token):
            continue
        return list(args[index:]) if not token.startswith("-") else []
    return []


def _is_proton_client(executable):
    return bool(_executable_names(executable) & _PROTON_EXECUTABLES)


def _nordvpn_daemon(command):
    """Find NordVPN's companion daemon when launching NordVPN GUI or CLI."""
    unwrapped = _unwrap_env_prefix(command)
    if not unwrapped or not (_executable_names(unwrapped[0]) & _NORDVPN_EXECUTABLES):
        return None
    located = shutil.which("nordvpnd", path=SYSTEM_PATH)
    if not located:
        return None
    try:
        daemon = Path(located).resolve(strict=True)
    except OSError:
        return None
    if daemon.is_file() and os.access(daemon, os.X_OK):
        return str(daemon)
    return None


def _seed_nordvpn_template(data_dir):
    target = data_dir / "ovpn_template.xslt"
    if target.exists():
        return
    source = Path("/var/lib/nordvpn/data/ovpn_template.xslt")
    try:
        if source.is_file():
            shutil.copyfile(source, target)
            target.chmod(0o600)
    except OSError:
        pass


def ensure_desktop_icon_alias(executable):
    """Install a hidden desktop alias so Wayland taskbars match custom app_ids."""
    names = _executable_names(executable)
    alias = next((_ICON_ALIASES[key] for key in _ICON_ALIASES if key in names), None)
    if alias is None:
        return None
    app_id, title, icon = alias
    data_home = _xdg_dir("XDG_DATA_HOME", Path.home() / ".local/share")
    applications = data_home / "applications"
    target = applications / f"{app_id}.desktop"
    content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={title}\n"
        f"Icon={icon}\n"
        "NoDisplay=true\n"
        "X-VPNDock-IconAlias=true\n"
    )
    try:
        if target.is_symlink() or target.exists():
            try:
                existing = target.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                return None
            if "X-VPNDock-IconAlias=true" not in existing:
                return None
            if existing == content:
                return target
        applications.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        target.chmod(0o644)
        return target
    except OSError:
        return None


def _host_gtk_appearance():
    """Extract safe GTK visual theme settings without importing arbitrary modules."""
    config_home = _xdg_dir("XDG_CONFIG_HOME", Path.home() / ".config")
    lines = []
    seen = set()
    for subdir in ("gtk-3.0", "gtk-4.0"):
        candidate = config_home / subdir / "settings.ini"
        try:
            if not candidate.is_file() or candidate.stat().st_size > 64 * 1024:
                continue
            raw_lines = candidate.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        in_settings = False
        for raw in raw_lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                in_settings = stripped == "[Settings]"
                continue
            if not in_settings or "=" not in stripped:
                continue
            key, _, value = stripped.partition("=")
            key = key.strip()
            value = value.strip()
            if key in _GTK_APPEARANCE_KEYS and key not in seen and value and "\n" not in value and "\r" not in value:
                lines.append(f"{key}={value}")
                seen.add(key)
        if lines:
            break
    if not lines:
        return None
    return "[Settings]\n" + "\n".join(lines) + "\n"


def _system_tools():
    tools = {name: shutil.which(name, path=SYSTEM_PATH) for name in DESKTOP_TOOLS}
    missing = [name for name, command in tools.items() if command is None]
    if missing:
        raise DesktopError("Private desktop services need " + ", ".join(missing) + ".")
    return tools


def _x11_display_socket():
    """Return (socket_path, normalized_display, authority_path) for an active X11/XWayland server."""
    raw_display = os.environ.get("DISPLAY")
    match = _X11_DISPLAY.fullmatch(raw_display) if raw_display else None
    if not match:
        return None, None, None
    display_num, screen = match.groups()
    normalized_display = f":{display_num}" + (f".{screen}" if screen is not None else "")
    socket_path = Path("/tmp/.X11-unix") / f"X{display_num}"
    try:
        if socket_path.is_symlink() or not socket_path.is_socket():
            return None, None, None
        if socket_path.stat().st_uid not in (os.getuid(), 0):
            return None, None, None
    except (OSError, RuntimeError):
        return None, None, None

    raw_auth = os.environ.get("XAUTHORITY") or ""
    auth_candidate = Path(raw_auth) if (raw_auth and Path(raw_auth).is_absolute()) else (Path.home() / ".Xauthority")
    authority = None
    try:
        resolved = auth_candidate.resolve(strict=True)
        info = resolved.stat()
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and 0 < info.st_size <= _MAX_XAUTH_BYTES and os.access(resolved, os.R_OK)):
            authority = resolved
    except (OSError, RuntimeError):
        authority = None
    return socket_path, normalized_display, authority


def _read_xauth_bytes(data, offset):
    if offset + 2 > len(data):
        return None, len(data)
    (length,) = struct.unpack_from(">H", data, offset)
    offset += 2
    end = offset + length
    if end > len(data):
        return None, len(data)
    return data[offset:end], end


def _stage_xauthority(source: Path, display_num: str, destination: Path) -> Path | None:
    """Filter Xauthority records for display_num and rewrite FamilyLocal entries to hostname 'vpndock'."""
    try:
        with source.open("rb") as stream:
            data = stream.read(_MAX_XAUTH_BYTES + 1)
    except OSError:
        return None
    if not data or len(data) > _MAX_XAUTH_BYTES:
        return None

    target_num = display_num.encode("ascii")
    offset = 0
    seen = set()
    records = []
    while offset + 2 <= len(data):
        (family,) = struct.unpack_from(">H", data, offset)
        offset += 2
        addr, offset = _read_xauth_bytes(data, offset)
        num, offset = _read_xauth_bytes(data, offset)
        name, offset = _read_xauth_bytes(data, offset)
        auth_data, offset = _read_xauth_bytes(data, offset)
        if None in (addr, num, name, auth_data):
            break
        if num not in (target_num, b""):
            continue
        if family == _XAUTH_FAMILY_WILD:
            record = (_XAUTH_FAMILY_WILD, addr, num, name, auth_data)
        elif family == _XAUTH_FAMILY_LOCAL:
            record = (_XAUTH_FAMILY_LOCAL, b"vpndock", num, name, auth_data)
        else:
            continue
        if record not in seen:
            seen.add(record)
            records.append(record)

    if not records:
        return None

    payload = bytearray()
    for family, addr, num, name, auth_data in records:
        payload.extend(struct.pack(">HH", family, len(addr)))
        payload.extend(addr)
        payload.extend(struct.pack(">H", len(num)))
        payload.extend(num)
        payload.extend(struct.pack(">H", len(name)))
        payload.extend(name)
        payload.extend(struct.pack(">H", len(auth_data)))
        payload.extend(auth_data)

    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
    return destination


@functools.lru_cache(maxsize=2)
def _bwrap_supports_tmp_overlay() -> bool:
    """Return True if bubblewrap supports --overlay-src and --tmp-overlay."""
    bwrap = shutil.which("bwrap", path=SYSTEM_PATH) or shutil.which("bwrap")
    if not bwrap:
        return False
    try:
        result = subprocess.run(
            [bwrap, "--help"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    out = result.stdout + result.stderr
    return "--tmp-overlay" in out and "--overlay-src" in out


def _needs_portable_overlay(directory: Path, executable: str | None) -> bool:
    """Return True when a self-contained proxy client folder needs copy-on-write writes inside its directory."""
    if not executable or not directory.is_dir():
        return False
    try:
        exe = Path(executable).resolve()
    except OSError:
        return False
    if not exe.is_relative_to(directory):
        return False
    if {name.casefold() for name in _executable_names(executable)} & _PORTABLE_OVERLAY_APPS:
        return True
    if (directory / "guiConfigs").is_dir() and (directory / "binConfigs").is_dir():
        return True
    return (directory / "ThroneCore").is_file() or (directory / "config/throne.db").is_file()


def _dri_render_nodes():
    """Return host unprivileged GPU render nodes (/dev/dri/renderD*) without exposing KMS cards."""
    dri = Path("/dev/dri")
    nodes = []
    try:
        if not dri.is_dir():
            return []
        for entry in sorted(dri.iterdir()):
            if not entry.name.startswith("renderD") or entry.is_symlink():
                continue
            info = entry.lstat()
            if stat.S_ISCHR(info.st_mode):
                nodes.append(entry)
    except OSError:
        return []
    return nodes


def desktop_dependencies(*, require_display=False):
    """Resolve display sockets for GUI clients without forwarding their runtime."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    name = os.environ.get("WAYLAND_DISPLAY")
    socket = None
    if runtime and name and re.fullmatch(r"wayland-[0-9]+", name) and Path(runtime).is_absolute():
        try:
            root = Path(runtime).resolve(strict=True)
            candidate = root / name
            if (root.stat().st_uid == os.getuid() and not candidate.is_symlink()
                    and candidate.is_socket() and candidate.stat().st_uid == os.getuid()):
                socket = candidate
        except (OSError, RuntimeError):
            pass
    x11_socket, x11_display, x11_authority = _x11_display_socket()
    if require_display and socket is None and x11_socket is None:
        raise DesktopError("Private GUI mode needs a verified Wayland or X11 display socket.")
    return DesktopDependencies(socket, _system_tools(), x11_socket, x11_display, x11_authority)


def _write(path, contents):
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o600)
    return str(path)


def _bus_config(kind, path, dconf_activation=None):
    # The session bus can start its own dconf writer, never host services.
    activation = f"  <servicedir>{escape(str(dconf_activation))}</servicedir>\n" if dconf_activation else ""
    return f"""<busconfig>
  <type>{kind}</type>
  <listen>unix:path={path}</listen>
  <auth>EXTERNAL</auth>
{activation}  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
"""


def _nm_config(uplink):
    unmanaged = sorted({"vpngate0", "vpd-ingress", NM_VETH_PEER, uplink})
    interfaces = ";".join(f"interface-name:{name}" for name in unmanaged)
    return f"""[main]
plugins=keyfile
auth-polkit=root-only
dns=default
rc-manager=unmanaged
no-auto-default=*
hostname-mode=none

[keyfile]
unmanaged-devices={interfaces}

[connectivity]
enabled=false
"""


def _copy_regular_nm_file(source, destination, mode, max_bytes):
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
        return False
    shutil.copyfile(source, destination)
    destination.chmod(mode)
    return True


def _stage_nm_vpn_plugins(data, *, plugin_dirs=_NM_VPN_PLUGIN_DIRS, lib_dirs=_NM_VPN_LIB_DIRS):
    """Copy NM VPN specs and editor libraries so they are owned by UID 0 in the userns."""
    args = []
    seen_plugin_dirs = set()
    plugin_root = data / "nm-vpn-plugins"
    for raw_dir in plugin_dirs:
        candidate = Path(raw_dir)
        if not candidate.is_dir():
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen_plugin_dirs:
            continue
        seen_plugin_dirs.add(resolved)
        staged = plugin_root / f"dir-{len(seen_plugin_dirs)}"
        copied = False
        for entry in sorted(resolved.iterdir()):
            if entry.suffix != ".name":
                continue
            try:
                if not copied:
                    plugin_root.mkdir(mode=0o755, exist_ok=True)
                    staged.mkdir(mode=0o755, exist_ok=True)
                if _copy_regular_nm_file(entry, staged / entry.name, 0o644, _MAX_NM_PLUGIN_SPEC_BYTES):
                    copied = True
            except OSError:
                continue
        if copied:
            args.extend(("--ro-bind", str(staged), str(resolved)))

    seen_lib_dirs = set()
    seen_lib_targets = set()
    lib_root = data / "nm-vpn-libs"
    for raw_dir in lib_dirs:
        candidate = Path(raw_dir)
        if not candidate.is_dir():
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen_lib_dirs:
            continue
        seen_lib_dirs.add(resolved)
        staged_dir = lib_root / f"dir-{len(seen_lib_dirs)}"
        for entry in sorted(resolved.iterdir()):
            if not (entry.name.startswith("libnm-vpn-plugin-") and entry.name.endswith(".so")):
                continue
            target = resolved / entry.name
            if target in seen_lib_targets:
                continue
            try:
                lib_root.mkdir(mode=0o755, exist_ok=True)
                staged_dir.mkdir(mode=0o755, exist_ok=True)
                destination = staged_dir / entry.name
                if _copy_regular_nm_file(entry, destination, 0o755, _MAX_NM_PLUGIN_LIB_BYTES):
                    seen_lib_targets.add(target)
                    args.extend(("--ro-bind", str(destination), str(target)))
            except OSError:
                continue
    return args


def _stage_openvpn_scripts(data):
    """Provide benign no-op DNS hook scripts inside /etc/openvpn when profiles reference them."""
    etc_openvpn = Path("/etc/openvpn")
    try:
        if not etc_openvpn.is_dir():
            return []
        resolved = etc_openvpn.resolve(strict=True)
    except OSError:
        return []
    noop = data / "openvpn-noop-up"
    noop.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    noop.chmod(0o755)
    targets = ("update-resolv-conf", "update-systemd-resolved")
    if all((resolved / name).is_file() and not (resolved / name).is_symlink() for name in targets):
        return [item for name in targets for item in ("--ro-bind", str(noop), str(resolved / name))]

    args = ["--tmpfs", str(resolved)]
    try:
        entries = sorted(resolved.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if entry.name in targets:
            continue
        try:
            if entry.is_dir():
                if os.access(entry, os.R_OK | os.X_OK):
                    args.extend(("--ro-bind", str(entry), str(resolved / entry.name)))
            elif entry.is_file() and os.access(entry, os.R_OK):
                args.extend(("--ro-bind", str(entry), str(resolved / entry.name)))
        except OSError:
            continue
    for name in targets:
        args.extend(("--ro-bind", str(noop), str(resolved / name)))
    return args


@functools.lru_cache(maxsize=8)
def _openvpn_has_dco(executable_path):
    """Return True if the installed OpenVPN binary includes Data Channel Offload."""
    try:
        result = subprocess.run(
            [executable_path, "--version"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return "[DCO]" in (result.stdout + result.stderr)


def _stage_openvpn_wrapper(data):
    """Wrap DCO-capable OpenVPN binaries inside the sandbox so TUN works without host CAP_NET_ADMIN."""
    candidates = [shutil.which("openvpn", path=SYSTEM_PATH), "/usr/bin/openvpn", "/usr/sbin/openvpn"]
    seen = set()
    targets = []
    for candidate in candidates:
        if not candidate:
            continue
        try:
            resolved = Path(candidate).resolve(strict=True)
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_file() and os.access(resolved, os.X_OK) and _openvpn_has_dco(str(resolved)):
            targets.append(resolved)
    if not targets:
        return []

    args = []
    for index, target in enumerate(targets):
        real_path = f"{RUNTIME}/openvpn-real" if len(targets) == 1 else f"{RUNTIME}/openvpn-real-{index}"
        wrapper = data / ("openvpn-wrapper" if len(targets) == 1 else f"openvpn-wrapper-{index}")
        wrapper.write_text(
            "#!/bin/sh\n"
            "for arg in \"$@\"; do\n"
            "    case \"$arg\" in\n"
            "        --disable-dco|--help|-h|--version|--show-*|--genkey|--mktun|--rmtun)\n"
            f"            exec {shlex.quote(real_path)} \"$@\"\n"
            "            ;;\n"
            "    esac\n"
            "done\n"
            f"exec {shlex.quote(real_path)} --disable-dco \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        args.extend(("--ro-bind", str(target), real_path, "--ro-bind", str(wrapper), str(target)))
    return args


def _extract_command_path_candidates(command_args, working_directory, home):
    """Collect candidate (raw_path, base_directory) pairs from CLI arguments or shell scripts."""
    if not command_args:
        return []
    base_dir = Path(working_directory).resolve() if working_directory else home
    candidates = []
    head_name = Path(command_args[0]).name
    if head_name in _SHELL_NAMES:
        for index, word in enumerate(command_args[1:-1], 1):
            if word == "--command" or re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word):
                from .validation import _shell_commands

                sim_cwd = base_dir
                for sub in _shell_commands(command_args[index + 1]):
                    if sub[0] == "cd":
                        target = sub[2] if (len(sub) >= 3 and sub[1] == "--") else (sub[1] if len(sub) >= 2 else "~")
                        candidates.append((target, sim_cwd))
                        if target == "~":
                            next_cwd = home
                        elif target.startswith("~/"):
                            next_cwd = Path(os.path.normpath(str(home / target[2:])))
                        else:
                            raw_target = Path(target)
                            joined = raw_target if raw_target.is_absolute() else (sim_cwd / raw_target)
                            next_cwd = Path(os.path.normpath(str(joined)))
                        try:
                            if next_cwd.is_dir():
                                sim_cwd = next_cwd.resolve()
                        except OSError:
                            pass
                        continue
                    for token in sub:
                        candidates.append((token, sim_cwd))
                        if "=" in token:
                            _, _, val = token.partition("=")
                            if val:
                                candidates.append((val, sim_cwd))
                return candidates
            if not word.startswith("-"):
                break

    for arg in command_args[1:]:
        candidates.append((arg, base_dir))
        if "=" in arg:
            _, _, val = arg.partition("=")
            if val:
                candidates.append((val, base_dir))
    return candidates


def _selected_mounts(hidden, home, protected, working_directory, executable, command_args=(), *, allow_overlay=False):
    """Restore narrowly selected files without bringing back host runtime paths."""
    user_trees = (home, Path("/tmp"))

    def allowed(path):
        return (any(path != tree and path.is_relative_to(tree) for tree in user_trees)
                and not any(path.is_relative_to(tree) for tree in (Path("/run"), Path("/var"), Path("/root"))))

    def check_tmp_owner(path, label):
        if path.is_relative_to(Path("/tmp")):
            info = path.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise DesktopError(f"Choose a temporary {label} owned by your user and not writable by others.")

    def mount_dir_args(directory):
        if allow_overlay and _needs_portable_overlay(directory, executable) and _bwrap_supports_tmp_overlay():
            return ("--overlay-src", str(directory), "--tmp-overlay", str(directory))
        return ("--ro-bind", str(directory), str(directory))

    args = []
    selected = None
    bound_dirs = []
    bound_files = set()
    if working_directory:
        cwd = Path(working_directory).resolve()
        if any(cwd.is_relative_to(path) for path in hidden):
            if cwd == home and cwd not in {Path("/"), Path("/run"), Path("/var"), Path("/root")}:
                args.extend(("--dir", str(cwd)))
            elif cwd not in protected:
                if not allowed(cwd) or any(path.is_relative_to(cwd) for path in protected):
                    raise DesktopError("Choose a program folder inside your home or a private temporary directory.")
                check_tmp_owner(cwd, "program folder")
                selected = cwd
                bound_dirs.append(selected)
                args.extend(mount_dir_args(cwd))
    if selected is None and allow_overlay and executable:
        try:
            exe_parent = Path(executable).absolute().parent.resolve()
        except (OSError, RuntimeError):
            exe_parent = None
        if (exe_parent is not None and exe_parent != home
                and any(exe_parent.is_relative_to(path) for path in hidden)
                and allowed(exe_parent)
                and exe_parent not in protected
                and not any(path.is_relative_to(exe_parent) or exe_parent.is_relative_to(path) for path in protected)
                and _needs_portable_overlay(exe_parent, executable)):
            check_tmp_owner(exe_parent, "program folder")
            selected = exe_parent
            bound_dirs.append(selected)
            args.extend(mount_dir_args(exe_parent))
    if executable:
        command = Path(executable).absolute()
        if any(command.is_relative_to(path) for path in hidden) and not (
                selected and command.is_relative_to(selected)) and not any(
                    command.is_relative_to(path) for path in protected):
            source = command.resolve()
            if not allowed(command) or any(source.is_relative_to(tree)
                                           for tree in (Path("/run"), Path("/var"), Path("/root"))):
                raise DesktopError("Choose an executable outside the host runtime and system state directories.")
            if not source.is_file() or not os.access(source, os.X_OK):
                raise DesktopError("The selected desktop client is not an executable file.")
            bound_files.add(command)
            args.extend(("--ro-bind", str(source), str(command)))

    validated = []
    seen_lexical = set()
    for raw_value, base in _extract_command_path_candidates(command_args, working_directory, home):
        if not raw_value or "\0" in raw_value or "://" in raw_value:
            continue
        if raw_value == "~":
            lexical = home
        elif raw_value.startswith("~/"):
            lexical = Path(os.path.normpath(str(home / raw_value[2:])))
        else:
            raw_path = Path(raw_value)
            joined = raw_path if raw_path.is_absolute() else (base / raw_path)
            lexical = Path(os.path.normpath(str(joined)))
        if lexical in seen_lexical:
            continue
        seen_lexical.add(lexical)
        try:
            if not lexical.exists():
                continue
        except OSError:
            continue
        if not any(lexical.is_relative_to(path) for path in hidden):
            continue
        source = lexical.resolve()
        if any(lexical.is_relative_to(p) or source.is_relative_to(p) for p in protected):
            raise DesktopError("Choose files outside VPN Dock's private configuration and runtime directories.")
        is_dir = source.is_dir()
        if is_dir and any(p.is_relative_to(lexical) or p.is_relative_to(source) for p in protected):
            raise DesktopError("Choose a folder outside VPN Dock's private configuration and runtime directories.")
        if lexical == home or not allowed(lexical):
            continue
        if any(source.is_relative_to(tree) for tree in (Path("/run"), Path("/var"), Path("/root"))):
            raise DesktopError("Choose files outside the host runtime and system state directories.")
        if lexical.is_relative_to(Path("/tmp")):
            linfo = lexical.lstat()
            info = source.stat()
            if (linfo.st_uid != os.getuid() or info.st_uid != os.getuid()
                    or info.st_mode & 0o022):
                raise DesktopError("Choose temporary files owned by your user and not writable by others.")
        validated.append((is_dir, lexical, source))

    validated.sort(key=lambda entry: (0 if entry[0] else 1, len(entry[1].parts), str(entry[1])))
    for is_dir, lexical, source in validated:
        if any(lexical.is_relative_to(bound_dir) for bound_dir in bound_dirs) or lexical in bound_files:
            continue
        args.extend(("--ro-bind", str(source), str(lexical)))
        if is_dir:
            bound_dirs.append(lexical)
        else:
            bound_files.add(lexical)
    return args


def terminal_command(command, *, working_directory=None):
    """Wrap a CLI command in an isolated desktop terminal emulator when requested."""
    if not command:
        raise DesktopError("Choose a command to run in the terminal.")
    if _executable_names(command[0]) & _TERMINAL_EMULATORS:
        return list(command)
    cwd = str(working_directory) if working_directory else ""
    shell_exec = ["/bin/sh", "-c", f"exec {shlex.join(command)}"]
    specs = (
        ("konsole", lambda exe: [exe, "--nofork", *(["--workdir", cwd] if cwd else []), "-e", *shell_exec]),
        ("kitty", lambda exe: [exe, "--single-instance=no", *(["--directory", cwd] if cwd else []), "--", *command]),
        ("ptyxis", lambda exe: [exe, "--standalone", *(["--working-directory", cwd] if cwd else []), "--", *command]),
        ("foot", lambda exe: [exe, *(["--working-directory", cwd] if cwd else []), "--", *command]),
        ("alacritty", lambda exe: [exe, *(["--working-directory", cwd] if cwd else []), "-e", *command]),
        ("kgx", lambda exe: [exe, *(["--working-directory", cwd] if cwd else []), "-e", *shell_exec]),
        ("gnome-terminal", lambda exe: [exe, "--wait", *(["--working-directory", cwd] if cwd else []), "--", *command]),
        ("xfce4-terminal", lambda exe: [exe, "--disable-server", *(["--working-directory", cwd] if cwd else []), "-x", *command]),
        ("wezterm", lambda exe: [exe, "start", *(["--cwd", cwd] if cwd else []), "--", *command]),
        ("xterm", lambda exe: [exe, "-e", *shell_exec]),
    )
    for name, builder in specs:
        if executable := shutil.which(name, path=SYSTEM_PATH):
            return builder(executable)
    raise DesktopError(
        "No supported terminal emulator found (install konsole, kitty, ptyxis, foot, alacritty, gnome-terminal, or xterm)."
    )


def _ensure_owned_subdir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise DesktopError("The VPN Dock profile subdirectories must be owned by your account.")
    return path


def _ensure_mount_file(path):
    if path.is_symlink() or path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise DesktopError("The VPN Dock profile configuration files must be regular files owned by your account.")
        return path
    fd = _owner_file(path, os.O_CREAT | os.O_EXCL | os.O_RDWR)
    os.close(fd)
    return path


def desktop_mounts(work, resolver, uplink, *, working_directory=None, require_display=False,
                   executable=None, command_args=(), keyring=None, profile=None,
                   sing_box=None, openvpn_auth=None, protected_extra=(), minimal=False):
    """Build the mounts and environment for a fresh private desktop stack."""
    dep = DesktopDependencies(None, {}) if minimal else desktop_dependencies(require_display=require_display)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", uplink):
        raise DesktopError("Invalid private desktop uplink name.")
    resolver = IPv4Address(resolver)
    work = Path(work).resolve()
    home = Path.home().resolve()
    hidden = [Path(path) for path in ("/run", "/tmp", "/var", "/home", "/root")]
    if not any(home.is_relative_to(path) for path in hidden) and home != Path("/"):
        hidden.append(home)
    protected = (work, ROOT) + tuple(
        path for path in (dep.wayland, dep.x11_socket, dep.x11_authority) if path is not None
    )
    if keyring:
        if any(path.is_relative_to(keyring.root) for path in protected):
            raise DesktopError("The private keyring directory must be separate from the app and its display.")
        protected += (keyring.root,)
    if profile:
        if any(path.is_relative_to(profile.root) for path in protected):
            raise DesktopError("The private profile directory must be separate from the app and its display.")
        protected += (profile.root,)
    for extra in protected_extra:
        extra_path = Path(extra).resolve()
        if any(path.is_relative_to(extra_path) or extra_path.is_relative_to(path) for path in protected):
            raise DesktopError("The protected directory must be separate from the app and its display.")
        protected += (extra_path,)
    restore = _selected_mounts(
        hidden, home, protected, working_directory, executable, command_args, allow_overlay=not minimal,
    )

    sb_source = None
    if sing_box is not None:
        try:
            sb_source = Path(sing_box).resolve(strict=True)
        except OSError as error:
            raise DesktopError("The bundled sing-box binary is unavailable.") from error
        if not sb_source.is_file() or not os.access(sb_source, os.X_OK):
            raise DesktopError("The bundled sing-box binary is not executable.")

    ovpn_auth_source = None
    if openvpn_auth is not None:
        try:
            ovpn_auth_source = Path(openvpn_auth).resolve(strict=True)
            with os.fdopen(_owner_file(ovpn_auth_source, os.O_RDONLY), "rb"):
                pass
        except OSError as error:
            raise DesktopError("The saved OpenVPN credentials file could not be verified.") from error

    is_lantern = False if minimal else bool(executable and _lantern_daemon([executable]))
    is_nordvpn = False if minimal else bool(executable and _nordvpn_daemon([executable]))
    is_proton = False if minimal else bool(executable and _is_proton_client(executable))
    is_openvpn = bool(openvpn_auth is not None or (executable and "openvpn" in _executable_names(executable)))

    data = work / "desktop"
    data.mkdir(mode=0o700)
    app_state = work / "app-state"
    app_state.mkdir(mode=0o700)
    config = None
    activation = None
    if not minimal:
        config = data / "NetworkManager"
        config.mkdir(mode=0o700)
        for name in ("conf.d", "system-connections"):
            (config / name).mkdir(mode=0o700)
        _write(config / "NetworkManager.conf", _nm_config(uplink))
        dconf = shutil.which("dconf-service", path=DCONF_PATH)
        activation = data / "session-services" if dconf else None
        if activation:
            activation.mkdir(mode=0o700)
            _write(data / "dconf-profile", "user-db:user\n")
            _write(activation / "ca.desrt.dconf.service",
                   f"[D-BUS Service]\nName=ca.desrt.dconf\nExec={shlex.quote(dconf)}\n")
        _write(data / "system.conf", _bus_config("system", SYSTEM_BUS))
        _write(data / "session.conf", _bus_config("session", SESSION_BUS, activation))
    machine_id_value = _read_profile_machine_id(profile.machine_id) if profile else (secrets.token_hex(16) + "\n")
    _write(data / "machine-id", machine_id_value)
    _write(data / "resolv.conf", f"nameserver {resolver}\noptions timeout:3 attempts:2\n")
    _write(data / "hosts", "127.0.0.1 localhost vpndock\n::1 localhost\n")
    shell = "/bin/bash" if Path("/bin/bash").is_file() else "/bin/sh"
    _write(data / "passwd", (
        f"root:x:0:0:VPN Dock desktop:{HOME}:{shell}\n"
        "nm-openvpn:x:0:0:NetworkManager OpenVPN:/:/sbin/nologin\n"
        "nobody:x:65534:65534:Nobody:/:/sbin/nologin\n"
    ))
    group_entries = (
        "root:x:0:\n"
        "nm-openvpn:x:0:\n"
        "nobody:x:65534:\n"
        + ("nordvpn:x:0:root\n" if is_nordvpn else "")
    )
    _write(data / "group", group_entries)
    _write(data / "nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n")

    args = ["--clearenv"]
    if dep.x11_socket is None:
        args.append("--unshare-ipc")
    args.extend((
        "--unshare-uts", "--hostname", "vpndock",
        "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
        "--dev-bind", "/dev/net/tun", "/dev/net/tun",
    ))
    if not minimal and (dep.wayland or dep.x11_socket):
        if render_nodes := _dri_render_nodes():
            args.extend(("--dir", "/dev/dri"))
            for node in render_nodes:
                args.extend(("--dev-bind", str(node), str(node)))
    if keyring:
        # Fedora's keyring daemon retains this capability when it drops the
        # other capabilities of the private user namespace at startup.
        args.extend(("--cap-add", "CAP_IPC_LOCK"))
    for path in hidden:
        if path.is_dir():
            args.extend(("--tmpfs", str(path)))

    for directory in ("/run/dbus", "/run/NetworkManager", "/var/lib/NetworkManager", "/var/lib/dbus"):
        args.extend(("--dir", directory))
    args.extend(("--symlink", "/run", "/var/run", "--symlink", "/etc/machine-id", "/var/lib/dbus/machine-id"))
    for directory in (RUNTIME, HOME, f"{HOME}/config", f"{HOME}/data", f"{HOME}/cache", f"{HOME}/state"):
        args.extend(("--perms", "0700", "--dir", directory))
    args.extend((
        "--symlink", f"{HOME}/config", f"{HOME}/.config",
        "--symlink", f"{HOME}/cache", f"{HOME}/.cache",
        "--perms", "0700", "--dir", f"{HOME}/.local",
        "--symlink", f"{HOME}/data", f"{HOME}/.local/share",
        "--symlink", f"{HOME}/state", f"{HOME}/.local/state",
    ))

    # The marker and the bootstrap script are the only host work paths
    # restored after the host runtime, home and temporary directories are hidden.
    args.extend(("--ro-bind", str(work), str(work), "--ro-bind", str(ROOT), str(ROOT),
                 "--bind", str(app_state), str(app_state)))
    if sb_source is not None:
        args.extend(("--ro-bind", str(sb_source), f"{RUNTIME}/sing-box"))
    if ovpn_auth_source is not None:
        args.extend(("--ro-bind", str(ovpn_auth_source), f"{RUNTIME}/openvpn.auth"))
    args.extend(restore)
    if profile:
        _private_directory(profile.data / "keyrings")
        args.extend((
            "--tmpfs", str(profile.root),
            "--bind", str(profile.config), f"{HOME}/config",
            "--bind", str(profile.data), f"{HOME}/data",
            "--bind", str(profile.cache), f"{HOME}/cache",
            "--bind", str(profile.state), f"{HOME}/state",
        ))
    if keyring:
        args.extend(("--tmpfs", str(keyring.root), "--bind", str(keyring.data), f"{HOME}/data/keyrings"))

    if not minimal:
        if gtk_ini := _host_gtk_appearance():
            gtk_file = _write(data / "gtk-settings.ini", gtk_ini)
            for gtk_dir in ("gtk-3.0", "gtk-4.0"):
                if profile:
                    gtk_path = _ensure_owned_subdir(profile.config / gtk_dir)
                    _ensure_mount_file(gtk_path / "settings.ini")
                else:
                    args.extend(("--perms", "0700", "--dir", f"{HOME}/config/{gtk_dir}"))
                args.extend(("--ro-bind", gtk_file, f"{HOME}/config/{gtk_dir}/settings.ini"))

    if is_lantern:
        lantern_dir = (_ensure_owned_subdir(profile.system / "lantern")
                       if profile else _private_directory(work / "lantern-data"))
        args.extend(("--dir", "/var/lib/lantern", "--bind", str(lantern_dir), "/var/lib/lantern"))
    if is_nordvpn:
        nord_dir = (_ensure_owned_subdir(profile.system / "nordvpn")
                    if profile else _private_directory(work / "nordvpn-data"))
        nord_data = _ensure_owned_subdir(nord_dir / "data")
        _ensure_owned_subdir(nord_dir / "conf")
        _seed_nordvpn_template(nord_data)
        args.extend(("--dir", "/var/lib/nordvpn", "--bind", str(nord_dir), "/var/lib/nordvpn"))
    if is_proton:
        if not Path("/etc/Proton").is_dir():
            raise DesktopError(
                "Proton VPN requires /etc/Proton to exist on the system. "
                "Start proton-vpn-daemon or create /etc/Proton first."
            )
        proton_dir = (_ensure_owned_subdir(profile.system / "proton")
                      if profile else _private_directory(work / "proton-etc"))
        args.extend(("--bind", str(proton_dir), "/etc/Proton"))

    if dep.wayland:
        args.extend(("--ro-bind", str(dep.wayland), f"{RUNTIME}/wayland"))
    xauth_file = None
    if dep.x11_socket and dep.x11_display:
        args.extend(("--dir", "/tmp/.X11-unix", "--ro-bind", str(dep.x11_socket), f"/tmp/.X11-unix/{dep.x11_socket.name}"))
        if dep.x11_authority:
            display_num = dep.x11_display.lstrip(":").split(".", 1)[0]
            xauth_file = _stage_xauthority(dep.x11_authority, display_num, data / "Xauthority")
            if xauth_file is not None:
                args.extend(("--ro-bind", str(xauth_file), f"{RUNTIME}/Xauthority"))
    if not minimal:
        if not Path("/etc/NetworkManager").is_dir():
            raise DesktopError("NetworkManager config directory is unavailable.")
        args.extend(("--bind", str(config), "/etc/NetworkManager"))
    for name in ("machine-id", "resolv.conf", "hosts", "passwd", "group", "nsswitch.conf"):
        target = Path("/etc", name).resolve()
        args.extend(("--ro-bind", str(data / name), str(target)))
    if not minimal:
        for path in ("/usr/lib/NetworkManager/conf.d", "/lib/NetworkManager/conf.d"):
            if Path(path).is_dir():
                resolved = str(Path(path).resolve())
                if resolved not in args:
                    args.extend(("--tmpfs", resolved))
        args.extend(_stage_nm_vpn_plugins(data))
    if not minimal or is_openvpn:
        args.extend(_stage_openvpn_scripts(data))
        args.extend(_stage_openvpn_wrapper(data))

    environment = {
        "HOME": HOME,
        "USER": "root",
        "LOGNAME": "root",
        "SHELL": shell,
        "TERM": "xterm-256color",
        "PATH": SYSTEM_PATH,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "XDG_RUNTIME_DIR": RUNTIME,
        "XDG_CONFIG_HOME": f"{HOME}/config",
        "XDG_DATA_HOME": f"{HOME}/data",
        "XDG_CACHE_HOME": f"{HOME}/cache",
        "XDG_STATE_HOME": f"{HOME}/state",
        "DOTNET_BUNDLE_EXTRACT_BASE_DIR": f"{HOME}/cache/dotnet",
        "GTK_USE_PORTAL": "0",
        "NO_AT_BRIDGE": "1",
        "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
        "DBUS_SYSTEM_BUS_ADDRESS": f"unix:path={SYSTEM_BUS}",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={SESSION_BUS}",
        "VPNDOCK_UPLINK": uplink,
    }
    if minimal:
        environment["VPNDOCK_MINIMAL_SANDBOX"] = "1"
    if activation:
        environment.update(GSETTINGS_BACKEND="dconf", DCONF_PROFILE=str(data / "dconf-profile"))
    else:
        environment["GSETTINGS_BACKEND"] = "memory"
    if keyring:
        environment["VPNDOCK_KEYRING_UNLOCK"] = "1"
    if dep.wayland:
        environment.update(
            XDG_SESSION_TYPE="wayland",
            WAYLAND_DISPLAY="wayland",
            GDK_BACKEND="wayland",
            GSK_RENDERER="cairo",
            QT_QPA_PLATFORM="wayland;xcb" if dep.x11_socket else "wayland",
        )
    if dep.x11_socket and dep.x11_display:
        environment["DISPLAY"] = dep.x11_display
        if xauth_file is not None:
            environment["XAUTHORITY"] = f"{RUNTIME}/Xauthority"
        if not dep.wayland:
            environment.update(
                XDG_SESSION_TYPE="x11",
                GDK_BACKEND="x11",
                GSK_RENDERER="cairo",
                QT_QPA_PLATFORM="xcb",
            )
    for key, value in environment.items():
        args.extend(("--setenv", key, value))
    return args


def _wait(check, processes, stop, label, timeout):
    until = time.monotonic() + timeout
    while not stop() and time.monotonic() < until:
        if any(process.poll() is not None for process in processes):
            raise DesktopError(f"{label} exited during startup.")
        if check():
            return
        time.sleep(0.075)
    if stop():
        raise InterruptedError("Stopped.")
    raise DesktopError(f"{label} did not become ready.")


def _dbus_reply(dbus_send, bus, destination, path, method, *args):
    try:
        result = subprocess.run(
            [dbus_send, f"--{bus}", "--print-reply", "--reply-timeout=500",
             f"--dest={destination}", path, method, *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=1, check=False,
        )
    except subprocess.TimeoutExpired:
        return b""
    return result.stdout if result.returncode == 0 else b""


def _has_name(dbus_send, bus, name):
    return b"boolean true" in _dbus_reply(
        dbus_send, bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus.NameHasOwner", f"string:{name}",
    )


def _keyring_unlocked(dbus_send):
    unlocked = _dbus_reply(
        dbus_send, "session", "org.freedesktop.secrets", "/org/freedesktop/secrets/aliases/default",
        "org.freedesktop.DBus.Properties.Get", "string:org.freedesktop.Secret.Collection", "string:Locked",
    )
    return b"boolean false" in unlocked


def _publish_pid(directory, pid):
    temporary = directory / f".app-{secrets.token_hex(8)}"
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as stream:
            stream.write(f"{pid}\n")
        temporary.replace(directory / "app.pid")
    finally:
        temporary.unlink(missing_ok=True)


def _lantern_daemon(command):
    """Find Lantern's companion daemon when launching the desktop client."""
    unwrapped = _unwrap_env_prefix(command)
    try:
        executable = Path(unwrapped[0]).resolve(strict=True)
    except (OSError, IndexError):
        return None
    if executable.name != "lantern":
        return None
    try:
        daemon = executable.with_name("lanternd").resolve(strict=True)
    except OSError:
        return None
    if daemon.is_file() and os.access(daemon, os.X_OK):
        return str(daemon)
    return None


def _write_sysctl(rel_path, value, *, required=False):
    target = Path("/proc/sys", rel_path)
    try:
        target.write_text(f"{value}\n", encoding="ascii")
    except OSError as error:
        if required:
            raise DesktopError(f"Could not configure sysctl {rel_path}: {error}.") from error


def _write_consolekit_session():
    """Expose an active local root session for NetworkManager's NMSessionMonitor."""
    ck_dir = Path("/run/ConsoleKit")
    ck_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    db = ck_dir / "database"
    db.write_text("[Session 1]\nuid=0\nis_active=true\nis_local=true\n", encoding="utf-8")
    db.chmod(0o644)


def _run_tool(args, *, input_text=None, timeout=5, label="command"):
    try:
        result = subprocess.run(
            args, input=input_text, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise DesktopError(f"Failed to run {label}: {error}.") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        suffix = f": {detail[0][:200]}" if detail else ""
        raise DesktopError(f"Private desktop {label} failed{suffix}")
    return result.stdout


def _uplink_default_route(ip_tool, uplink):
    """Return (gateway, onlink) for the active IPv4 default route on uplink."""
    try:
        shown = subprocess.run(
            [ip_tool, "-j", "-4", "route", "show", "default", "dev", uplink],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
        if shown.returncode == 0 and shown.stdout.strip():
            entries = json.loads(shown.stdout)
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and entry.get("dst", "default") == "default":
                        flags = entry.get("flags", ()) or ()
                        return entry.get("gateway"), "onlink" in flags
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    try:
        probed = subprocess.run(
            [ip_tool, "-j", "-4", "route", "get", "1.1.1.1"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
        if probed.returncode == 0 and probed.stdout.strip():
            entries = json.loads(probed.stdout)
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and entry.get("dev") == uplink:
                        return entry.get("gateway"), False
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None, False


def _prepare_nm_uplink_forwarding(uplink):
    """Set up veth + policy-routed masquerading from NetworkManager's bridge to uplink."""
    if not uplink or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", uplink):
        return False
    ip_tool = shutil.which("ip", path=SYSTEM_PATH)
    nft_tool = shutil.which("nft", path=SYSTEM_PATH)
    if not ip_tool or not nft_tool:
        return False

    gateway, onlink = _uplink_default_route(ip_tool, uplink)
    _run_tool([ip_tool, "link", "add", NM_VETH_PORT, "type", "veth", "peer", "name", NM_VETH_PEER],
              label="NM uplink veth creation")
    _run_tool([ip_tool, "addr", "add", NM_PEER_CIDR, "dev", NM_VETH_PEER], label="NM peer address setup")
    _run_tool([ip_tool, "link", "set", NM_VETH_PORT, "up"], label="NM port link up")
    _run_tool([ip_tool, "link", "set", NM_VETH_PEER, "up"], label="NM peer link up")

    _write_sysctl("net/ipv4/ip_forward", "1", required=True)
    _write_sysctl("net/ipv4/conf/all/rp_filter", "0")
    _write_sysctl(f"net/ipv4/conf/{uplink}/rp_filter", "0")
    _write_sysctl(f"net/ipv4/conf/{NM_VETH_PEER}/rp_filter", "0")
    _write_sysctl(f"net/ipv4/conf/{NM_VETH_PEER}/accept_local", "1", required=True)

    route_cmd = [ip_tool, "-4", "route", "replace", "default"]
    if gateway:
        route_cmd.extend(["via", gateway])
    route_cmd.extend(["dev", uplink])
    if gateway and onlink:
        route_cmd.append("onlink")
    route_cmd.extend(["table", NM_FORWARD_TABLE])
    _run_tool(route_cmd, label="NM forwarding route")
    _run_tool([ip_tool, "-4", "rule", "add", "pref", NM_FORWARD_PREF,
               "iif", NM_VETH_PEER, "lookup", NM_FORWARD_TABLE], label="NM forwarding rule")

    nft_rules = (
        "table ip vpndock_nm_nat {\n"
        "    chain raw_output {\n"
        "        type filter hook output priority raw; policy accept;\n"
        f'        oifname "{NM_BRIDGE}" ip saddr {NM_BRIDGE_IP} notrack\n'
        "    }\n"
        "    chain postrouting {\n"
        "        type nat hook postrouting priority srcnat; policy accept;\n"
        f'        iifname "{NM_VETH_PEER}" oifname "{uplink}" ip saddr {NM_BRIDGE_IP} masquerade\n'
        "    }\n"
        "}\n"
    )
    _run_tool([nft_tool, "-f", "-"], input_text=nft_rules, label="NM forwarding NAT")
    return True


def _activate_nm_uplink(nmcli):
    """Expose a managed bridge uplink in NetworkManager without overriding the real default route."""
    _run_tool([
        nmcli, "connection", "add", "type", "bridge", "ifname", NM_BRIDGE,
        "con-name", "vpndock-uplink", "bridge.stp", "no", "bridge.forward-delay", "0",
        "ipv4.method", "manual", "ipv4.addresses", NM_BRIDGE_CIDR,
        "ipv4.gateway", NM_PEER_IP, "ipv4.route-metric", NM_UPLINK_METRIC,
        "ipv6.method", "disabled", "connection.autoconnect", "no",
    ], label="NM uplink bridge profile")
    _run_tool([
        nmcli, "connection", "add", "type", "bridge-slave", "ifname", NM_VETH_PORT,
        "con-name", "vpndock-uplink-port", "master", NM_BRIDGE,
        "connection.autoconnect", "no",
    ], label="NM uplink port profile")
    _run_tool([nmcli, "connection", "up", "vpndock-uplink"], label="NM uplink activation")
    _run_tool([nmcli, "connection", "up", "vpndock-uplink-port"], label="NM uplink port activation")
    _write_sysctl(f"net/ipv4/conf/{NM_BRIDGE}/rp_filter", "0")
    _write_sysctl(f"net/ipv4/conf/{NM_BRIDGE}/accept_local", "1", required=True)


def run_desktop(marker, command):
    """Start and supervise services and the VPN in the same private namespaces."""
    if os.geteuid() != 0:
        raise DesktopError("Private desktop requires a root mapping inside its user namespace.")
    # Root in the initial user namespace must never run this launcher.
    try:
        maps = [tuple(map(int, line.split())) for line in Path("/proc/self/uid_map").read_text().splitlines()]
    except (OSError, ValueError) as error:
        raise DesktopError("Could not verify the private desktop user namespace.") from error
    if not maps or maps == [(0, 0, 4294967295)] or not command:
        raise DesktopError("Refused to start desktop services outside a private user namespace.")

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    minimal = os.environ.pop("VPNDOCK_MINIMAL_SANDBOX", "") == "1"
    work = Path(marker).parent
    data = work / "desktop"
    unlock = os.environ.pop("VPNDOCK_KEYRING_UNLOCK", "") == "1"
    uplink = os.environ.pop("VPNDOCK_UPLINK", "")
    stopped = False
    services = []
    optional_services = []
    app = None

    def notify_stop(*_):
        nonlocal stopped
        stopped = True

    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, notify_stop)

    def start(*args, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        process = subprocess.Popen(args, stdin=stdin, stdout=stdout, stderr=stderr)
        services.append(process)
        return process

    try:
        _wait(lambda: Path(marker).is_file(), (), lambda: stopped, "Private uplink", 25)
        if not minimal:
            tools = _system_tools()
            _write_consolekit_session()
            nm_uplink_ready = _prepare_nm_uplink_forwarding(uplink) if uplink else False
            for kind, socket in (("system", SYSTEM_BUS), ("session", SESSION_BUS)):
                process = start(tools["dbus-daemon"], "--nofork", f"--config-file={data / (kind + '.conf')}")
                _wait(lambda: Path(socket).is_socket(), (process,), lambda: stopped, f"Private {kind} D-Bus", 5)

            manager = start(tools["NetworkManager"], "--no-daemon", "--log-level=WARN")
            _wait(lambda: _has_name(tools["dbus-send"], "system", "org.freedesktop.NetworkManager"),
                  (manager,), lambda: stopped, "Private NetworkManager", 14)
            if nm_uplink_ready:
                _activate_nm_uplink(tools["nmcli"])

            if keyring := shutil.which("gnome-keyring-daemon", path=SYSTEM_PATH):
                if unlock:
                    try:
                        daemon = start(keyring, "--foreground", "--components=secrets", "--unlock", stdin=sys.stdin)
                    finally:
                        sys.stdin.close()
                else:
                    daemon = start(keyring, "--foreground", "--components=secrets")
                try:
                    _wait(lambda: _has_name(tools["dbus-send"], "session", "org.freedesktop.secrets"),
                          (daemon,), lambda: stopped, "Private Secret Service", 5)
                    if unlock:
                        if not _keyring_unlocked(tools["dbus-send"]):
                            raise DesktopError("Could not unlock the application's private keyring.")
                        print("The application's private keyring is unlocked.", flush=True)
                except DesktopError as error:
                    if unlock:
                        raise
                    print(error, flush=True)
                    if daemon.poll() is None:
                        daemon.terminate()
                    services.remove(daemon)
                    optional_services.append(daemon)
            else:
                if unlock:
                    raise DesktopError("gnome-keyring is required to unlock this application's private keyring.")
                print("Private Secret Service unavailable. Some VPN clients need gnome-keyring.", flush=True)

            print("Private NetworkManager and desktop buses are ready.", flush=True)
            if lantern_daemon := _lantern_daemon(command):
                for directory in ("/var/lib/lantern", "/var/log/lantern", "/run/lantern"):
                    Path(directory).mkdir(mode=0o755, parents=True, exist_ok=True)
                lanternd = start(
                    lantern_daemon, "run", "--log-level=warn",
                    "--data-path=/var/lib/lantern", "--log-path=/var/log/lantern",
                )
                _wait(lambda: Path("/var/run/lantern/lanternd.sock").is_socket(),
                      (lanternd,), lambda: stopped, "Private Lantern daemon", 10)
                print("Private Lantern daemon is ready.", flush=True)
            if nordvpn_daemon := _nordvpn_daemon(command):
                for directory in ("/var/lib/nordvpn/data", "/var/lib/nordvpn/conf", "/var/log/nordvpn", "/run/nordvpn"):
                    Path(directory).mkdir(mode=0o755, parents=True, exist_ok=True)
                log_fd = os.open(
                    "/var/log/nordvpn/daemon.log",
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                with os.fdopen(log_fd, "wb") as daemon_log:
                    nordvpnd = start(nordvpn_daemon, stdout=daemon_log, stderr=subprocess.STDOUT)
                _wait(lambda: Path("/run/nordvpn/nordvpnd.sock").is_socket(),
                      (nordvpnd,), lambda: stopped, "Private NordVPN daemon", 12)
                print("Private NordVPN daemon is ready.", flush=True)
        app = subprocess.Popen(command, stdin=subprocess.DEVNULL)
        _publish_pid(work / "app-state", app.pid)
        while not stopped and app.poll() is None:
            if any(process.poll() is not None for process in services):
                raise DesktopError("A private desktop service stopped.")
            time.sleep(0.1)
        return app.returncode or 0
    except InterruptedError:
        return 0
    finally:
        processes = ([app] if app is not None else []) + list(reversed(services)) + optional_services
        for process in processes:
            if process.poll() is None:
                process.terminate()
        deadline = time.monotonic() + 1.5
        for process in processes:
            try:
                process.wait(timeout=max(0.05, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    try:
        sys.exit(run_desktop(sys.argv[1], sys.argv[2:]))
    except (DesktopError, OSError, IndexError, ValueError) as error:
        sys.exit(str(error))
