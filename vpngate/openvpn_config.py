"""Inspect .ovpn profiles and manage private per-profile OpenVPN credentials."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import stat

OVPN_VIRTUAL_CMD = "vpndock-ovpn"
MAX_OVPN_BYTES = 1024 * 1024
_INLINE_BLOCKS = frozenset({
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh", "secret", "extra-certs",
})
_BLOCK_START = re.compile(r"^<([A-Za-z0-9-]+)>$")
_BLOCK_END = re.compile(r"^</([A-Za-z0-9-]+)>$")


@dataclass(frozen=True)
class OpenVPNInfo:
    path: Path
    needs_auth: bool
    has_auth_file: bool
    proto: str
    remotes: tuple[str, ...]


def openvpn_auth_dir() -> Path:
    """Return the private directory holding saved OpenVPN credential files."""
    configured = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    if not configured.is_absolute():
        configured = Path.home() / ".config"
    return configured.resolve() / "vpndock" / "openvpn-auth"


def openvpn_auth_path(ovpn_path: str | Path) -> Path:
    """Return the per-profile credential path without following symlinks when writing."""
    resolved = Path(ovpn_path).expanduser().resolve()
    digest = hashlib.sha256(os.fsencode(resolved)).hexdigest()
    return openvpn_auth_dir() / f"{digest}.auth"


def _ensure_private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise OSError("VPN Dock private directories must be owned by your account with mode 0700.")
    return path


def _validate_credential(value: str, field: str) -> str:
    if not value:
        raise ValueError(f"Enter the OpenVPN {field}.")
    if any(bad in value for bad in ("\n", "\r", "\0")):
        raise ValueError(f"OpenVPN {field} cannot contain line breaks or NUL bytes.")
    return value


def save_openvpn_auth(ovpn_path: str | Path, username: str, password: str) -> Path:
    """Atomically store OpenVPN credentials in an isolated 0600 file."""
    user = _validate_credential(username.strip(), "username")
    pw = _validate_credential(password, "password")
    auth_root = openvpn_auth_dir()
    auth_root.parent.parent.mkdir(parents=True, exist_ok=True)
    _ensure_private_dir(auth_root.parent)
    _ensure_private_dir(auth_root)
    target = openvpn_auth_path(ovpn_path)

    temporary = auth_root / f".auth-{secrets.token_hex(8)}.tmp"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(f"{user}\n{pw}\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return target


def load_openvpn_username(ovpn_path: str | Path) -> tuple[str, bool]:
    """Return (saved_username, has_password) without ever exposing the password."""
    target = openvpn_auth_path(ovpn_path)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return "", False
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                return "", False
            raw = stream.read(8192).decode("utf-8")
    except (OSError, UnicodeError):
        return "", False
    lines = raw.splitlines()
    if len(lines) < 2:
        return "", False
    username = lines[0].strip()
    has_pw = bool(lines[1])
    return (username, True) if (username and has_pw) else ("", False)


def has_saved_openvpn_auth(ovpn_path: str | Path) -> bool:
    username, has_pw = load_openvpn_username(ovpn_path)
    return bool(username and has_pw)


def clear_openvpn_auth(ovpn_path: str | Path) -> None:
    """Remove saved OpenVPN credentials for the given profile if present."""
    target = openvpn_auth_path(ovpn_path)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid():
        target.unlink(missing_ok=True)


def inspect_ovpn(path: str | Path) -> OpenVPNInfo:
    """Inspect an OpenVPN .ovpn profile for protocol, remotes, and auth-user-pass requirements."""
    cfg_path = Path(path).expanduser()
    try:
        info = cfg_path.stat()
    except OSError as error:
        raise ValueError(f"Cannot read OpenVPN config file: {cfg_path}") from error
    if not cfg_path.is_file():
        raise ValueError(f"Choose a valid OpenVPN .ovpn file: {cfg_path}")
    if info.st_size > MAX_OVPN_BYTES:
        raise ValueError("OpenVPN config file is too large.")
    try:
        text = cfg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"Could not read OpenVPN config file as UTF-8: {cfg_path}") from error

    in_block = ""
    needs_auth = False
    has_auth_file = False
    proto = ""
    remotes: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if in_block:
            if match := _BLOCK_END.fullmatch(line):
                if match.group(1).casefold() == in_block:
                    in_block = ""
            continue
        if match := _BLOCK_START.fullmatch(line):
            tag = match.group(1).casefold()
            if tag in _INLINE_BLOCKS or tag not in {"connection"}:
                in_block = tag
            continue
        if line.startswith("#") or line.startswith(";"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        if not tokens:
            continue
        directive = tokens[0].casefold()
        if directive == "auth-user-pass":
            if len(tokens) >= 2:
                has_auth_file = True
            else:
                needs_auth = True
        elif directive == "proto" and len(tokens) >= 2:
            raw_proto = tokens[1].casefold()
            if raw_proto.startswith("tcp"):
                proto = "tcp"
            elif raw_proto.startswith("udp"):
                proto = "udp"
        elif directive == "remote" and len(tokens) >= 2:
            host = tokens[1]
            port = tokens[2] if len(tokens) >= 3 else ""
            if len(tokens) >= 4:
                rproto = tokens[3].casefold()
                if rproto.startswith("tcp") and not proto:
                    proto = "tcp"
                elif rproto.startswith("udp") and not proto:
                    proto = "udp"
            endpoint = f"{host}:{port}" if port else host
            if endpoint not in remotes:
                remotes.append(endpoint)

    return OpenVPNInfo(
        path=cfg_path.resolve(),
        needs_auth=needs_auth,
        has_auth_file=has_auth_file,
        proto=proto or "udp",
        remotes=tuple(remotes),
    )


def openvpn_command(config_path: str | Path, *, ask_auth: bool = False) -> str:
    """Format the internal command representation for 1-click OpenVPN launch."""
    base = f"{OVPN_VIRTUAL_CMD} --config {shlex.quote(str(Path(config_path).expanduser()))}"
    return f"{base} --ask-auth" if ask_auth else base


def extract_openvpn_command(command: str) -> tuple[str, bool] | None:
    """Return (config_path, ask_auth) if `command` targets VPN Dock's OpenVPN runner."""
    text = command.strip()
    if not text:
        return None
    try:
        tokens = shlex.split(text)
    except ValueError:
        return None
    if not tokens or os.path.basename(tokens[0]) != OVPN_VIRTUAL_CMD:
        return None
    ask_auth = False
    cfg_path = None
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token == "--ask-auth":
            ask_auth = True
        elif token == "--config":
            if index + 1 >= len(tokens) or not tokens[index + 1]:
                return None
            cfg_path = tokens[index + 1]
            index += 1
        elif token.startswith("--config="):
            cfg_path = token.partition("=")[2]
            if not cfg_path:
                return None
        elif not token.startswith("-") and cfg_path is None:
            cfg_path = token
        else:
            return None
        index += 1
    if not cfg_path:
        return None
    return cfg_path, ask_auth


def summarize_openvpn_info(info: OpenVPNInfo) -> str:
    """Return a concise single-line summary for UI display."""
    parts = [info.proto.upper()]
    if info.remotes:
        extra = f" (+{len(info.remotes) - 1})" if len(info.remotes) > 1 else ""
        parts.append(f"{info.remotes[0]}{extra}")
    if info.needs_auth and not info.has_auth_file:
        if has_saved_openvpn_auth(info.path):
            user, _ = load_openvpn_username(info.path)
            parts.append(f"Saved login ({user})")
        else:
            parts.append("Login required")
    return " · ".join(parts)
