"""Persist non-secret VPN Dock UI preferences and saved VPN clients."""

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import secrets
import stat

from .core import GatewayError, display_command_name
from .ingress import Upstream

SAVED_CLIENT_LIMIT = 12


@dataclass(frozen=True)
class SavedClient:
    name: str
    command: str
    folder: str = ""
    icon: str = ""
    terminal: bool = False
    category: str = ""


@dataclass(frozen=True)
class Settings:
    command: str = ""
    folder: str = ""
    interface: str = "auto"
    port: int = 1089
    upstream: str = ""
    saved_clients: tuple[SavedClient, ...] = ()
    terminal: bool = False


def settings_path() -> Path:
    configured = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    if not configured.is_absolute():
        configured = Path.home() / ".config"
    return configured.resolve() / "vpndock" / "settings.json"


def sanitize_upstream(raw: str) -> str | None:
    """Normalize a SOCKS5 upstream endpoint and strip any embedded credentials."""
    value = raw.strip()
    if not value:
        return ""
    try:
        parsed = Upstream.parse(value)
    except (GatewayError, ValueError):
        return None
    return parsed.address if parsed else ""


def upsert_saved_client(
    clients: tuple[SavedClient, ...],
    item: SavedClient,
    *,
    limit: int = SAVED_CLIENT_LIMIT,
    terminal: bool | None = None,
    category: str | None = None,
) -> tuple[SavedClient, ...]:
    """Insert or move a saved VPN client to the front, preserving icon/name/category fallbacks."""
    command = item.command.strip()
    if not command:
        return tuple(clients)[:limit]
    raw_name = item.name.strip()
    name = raw_name
    icon = item.icon.strip()
    folder = item.folder
    existing_terminal = False
    existing_category = ""
    others = []
    for existing in clients:
        if existing.command.strip() == command:
            if not name:
                name = existing.name
            if not icon:
                icon = existing.icon
            if not folder:
                folder = existing.folder
            existing_terminal = existing.terminal
            existing_category = existing.category
        else:
            others.append(existing)
    if not name:
        name = display_command_name(command) or command
    resolved_terminal = (
        bool(terminal) if terminal is not None
        else (existing_terminal if not raw_name and not item.terminal else bool(item.terminal))
    )
    resolved_category = (
        category.strip() if category is not None
        else (item.category.strip() or existing_category)
    )
    entry = SavedClient(
        name=name, command=command, folder=folder, icon=icon,
        terminal=resolved_terminal, category=resolved_category,
    )
    return (entry, *others)[:limit]


def remove_saved_client(clients: tuple[SavedClient, ...], command: str) -> tuple[SavedClient, ...]:
    """Remove any saved VPN client matching the given command."""
    target = command.strip()
    return tuple(entry for entry in clients if entry.command.strip() != target)


def _load_saved_clients(raw) -> tuple[SavedClient, ...]:
    if not isinstance(raw, list):
        return ()
    clients = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        command = item.get("command")
        name = item.get("name")
        folder = item.get("folder", "")
        icon = item.get("icon", "")
        raw_terminal = item.get("terminal", False)
        raw_category = item.get("category", "")
        if not (isinstance(command, str) and isinstance(name, str)):
            continue
        command = command.strip()
        name = name.strip()
        if not command or not name or command in seen:
            continue
        seen.add(command)
        clients.append(SavedClient(
            name=name,
            command=command,
            folder=folder if isinstance(folder, str) else "",
            icon=icon.strip() if isinstance(icon, str) else "",
            terminal=raw_terminal if isinstance(raw_terminal, bool) else False,
            category=raw_category.strip() if isinstance(raw_category, str) else "",
        ))
        if len(clients) >= SAVED_CLIENT_LIMIT:
            break
    return tuple(clients)


def load_settings() -> Settings:
    """Load saved VPN Dock settings, falling back to safe defaults on errors."""
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return Settings()
    if not isinstance(data, dict):
        return Settings()

    command = data.get("command")
    folder = data.get("folder")
    raw_interface = data.get("interface")
    interface = (
        raw_interface.strip()
        if isinstance(raw_interface, str) and 1 <= len(raw_interface.strip()) <= 15
        else "auto"
    )
    raw_port = data.get("port", 1089)
    port = (
        raw_port
        if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1024 <= raw_port <= 65535
        else 1089
    )
    raw_upstream = data.get("upstream")
    upstream = sanitize_upstream(raw_upstream) if isinstance(raw_upstream, str) else ""
    raw_terminal = data.get("terminal", False)
    return Settings(
        command=command if isinstance(command, str) else "",
        folder=folder if isinstance(folder, str) else "",
        interface=interface,
        port=port,
        upstream="" if upstream is None else upstream,
        saved_clients=_load_saved_clients(data.get("saved_clients")),
        terminal=raw_terminal if isinstance(raw_terminal, bool) else False,
    )


def save_settings(settings: Settings) -> None:
    """Persist VPN Dock settings with private directory and atomic 0600 file writes."""
    upstream = sanitize_upstream(settings.upstream)
    if upstream is None:
        raise ValueError("Invalid upstream SOCKS5 address.")
    path = settings_path()
    path.parent.parent.mkdir(parents=True, exist_ok=True)
    parent = path.parent
    parent.mkdir(mode=0o700, exist_ok=True)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise OSError("The VPN Dock configuration directory must be owned by your account.")

    payload = {
        "command": settings.command,
        "folder": settings.folder,
        "interface": settings.interface,
        "port": settings.port,
        "upstream": upstream,
        "terminal": bool(settings.terminal),
        "saved_clients": [asdict(client) for client in settings.saved_clients[:SAVED_CLIENT_LIMIT]],
    }
    temporary = parent / f".settings-{secrets.token_hex(8)}.tmp"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
