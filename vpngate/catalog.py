"""Categorize installed VPN and local-proxy clients into clickable UI shortcuts."""

from dataclasses import dataclass
from pathlib import Path
import shlex

from .core import command_head_tokens
from .openvpn_config import extract_openvpn_command
from .validation import SandboxedPackageError, flatpak_target, unwrap_env_prefix, validate_native
from .wireguard import extract_wireguard_config_path

CATEGORY_VPN_APPS = "vpn_apps"
CATEGORY_WIREGUARD = "wireguard"
CATEGORY_OPENVPN = "openvpn"
CATEGORY_SPECIAL = "special_apps"
CATEGORY_PROXY_APPS = "proxy_apps"
ALL_CATEGORIES = (
    CATEGORY_VPN_APPS,
    CATEGORY_WIREGUARD,
    CATEGORY_OPENVPN,
    CATEGORY_SPECIAL,
    CATEGORY_PROXY_APPS,
)

_SKIP_EXECUTABLES = frozenset({
    "distrobox-enter", "distrobox", "toolbox", "podman", "docker",
    "flatpak-spawn", "snap", "systemsettings", "systemsettings5",
    "kcmshell5", "kcmshell6",
})
_SELF_IDENTIFIERS = frozenset({
    "io.github.vpndock.vpndock", "vpndock", "vpn-dock",
    "io.github.tundock.tundock", "tundock",
})


@dataclass(frozen=True)
class _SignatureRule:
    tokens: frozenset[str]
    category: str
    badge: str
    flatpak_badge: str = ""
    priority: int = 50


_SIGNATURE_RULES = (
    _SignatureRule(
        tokens=frozenset({
            "protonvpn-app", "proton-vpn-gtk-app", "protonvpn", "protonvpn-cli",
            "proton.vpn.app.gtk", "proton vpn",
        }),
        category=CATEGORY_VPN_APPS,
        badge="TUN · NetworkManager",
        priority=10,
    ),
    _SignatureRule(
        tokens=frozenset({"nordvpn-gui", "nordvpn", "com.nordvpn.nordvpn-gui"}),
        category=CATEGORY_VPN_APPS,
        badge="Daemon · TUN",
        priority=20,
    ),
    _SignatureRule(
        tokens=frozenset({"mullvad-vpn", "mullvad-gui", "net.mullvad.mullvadvpn", "mullvad vpn"}),
        category=CATEGORY_VPN_APPS,
        badge="TUN · WireGuard",
        priority=30,
    ),
    _SignatureRule(
        tokens=frozenset({"mozillavpn", "org.mozilla.vpn", "mozilla vpn"}),
        category=CATEGORY_VPN_APPS,
        badge="TUN · WireGuard",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"eddie-ui", "airvpn"}),
        category=CATEGORY_VPN_APPS,
        badge="TUN · OpenVPN",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({
            "windscribe", "windscribe-cli", "ivpn-ui", "ivpn", "expressvpn-gui",
            "expressvpn", "surfshark", "pia-client", "riseup-vpn", "bitmask",
            "amneziavpn", "org.amneziavpn.amneziavpn",
        }),
        category=CATEGORY_VPN_APPS,
        badge="TUN · Desktop",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"lantern", "org.getlantern.lantern"}),
        category=CATEGORY_SPECIAL,
        badge="Daemon · TUN",
        priority=10,
    ),
    _SignatureRule(
        tokens=frozenset({"outline-client", "org.getoutline.client"}),
        category=CATEGORY_SPECIAL,
        badge="TUN · Shadowsocks",
        priority=20,
    ),
    _SignatureRule(
        tokens=frozenset({"cloudflare-warp", "warp-cli"}),
        category=CATEGORY_SPECIAL,
        badge="Daemon · TUN",
        priority=30,
    ),
    _SignatureRule(
        tokens=frozenset({"psiphon", "psiphonlinuxgui"}),
        category=CATEGORY_SPECIAL,
        badge="Special VPN",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"v2rayn"}),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=10,
    ),
    _SignatureRule(
        tokens=frozenset({"io.frama.tractor.carburetor", "carburetor"}),
        category=CATEGORY_PROXY_APPS,
        badge="Tor · SOCKS5",
        flatpak_badge="Flatpak · Tor proxy",
        priority=20,
    ),
    _SignatureRule(
        tokens=frozenset({"throne", "throne-url-handler"}),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=30,
    ),
    _SignatureRule(
        tokens=frozenset({"nekoray", "nekobox"}),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"hiddify", "hiddifynext", "app.hiddify.hiddifynext"}),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({
            "clash-verge", "clash-verge-rev", "flclash", "mihomo-party", "clash-nyanpasu",
        }),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"v2raya", "gui.for.singbox", "sing-box-gui", "shadowsocks-qt5", "qv2ray"}),
        category=CATEGORY_PROXY_APPS,
        badge="SOCKS5 / HTTP",
        priority=40,
    ),
    _SignatureRule(
        tokens=frozenset({"orbot"}),
        category=CATEGORY_PROXY_APPS,
        badge="Tor · SOCKS5",
        priority=40,
    ),
)


@dataclass(frozen=True)
class AppShortcut:
    name: str
    command: str
    folder: str
    icon: str
    category: str
    badge: str
    terminal: bool = False
    is_flatpak: bool = False


def desktop_exec_args(raw_exec: str) -> list[str]:
    """Parse a desktop Exec value and strip freedesktop field placeholders."""
    try:
        tokens = shlex.split(raw_exec)
    except ValueError:
        return []
    return [
        arg.replace("%%", "%")
        for arg in tokens
        if not arg.startswith("%") and arg not in ("@@", "@@u")
    ]


def desktop_app_icon(app) -> str:
    """Extract an icon name or file path from a desktop app entry."""
    icon = (app.get_string("Icon") or "").strip()
    if not icon and (gicon := app.get_icon()) is not None:
        icon = (gicon.to_string() or "").strip()
    return icon


def classify_desktop_entry(
    app_id: str,
    display_name: str,
    exec_argv: list[str],
    *,
    is_flatpak: bool = False,
) -> tuple[str, str, int] | None:
    """Return (category, badge, priority) for known VPN/proxy entries, else None."""
    unwrapped = unwrap_env_prefix(exec_argv)
    if not unwrapped:
        return None
    head_name = Path(unwrapped[0]).name.casefold()
    if head_name in _SKIP_EXECUTABLES:
        return None

    candidates = {head_name}
    try:
        flatpak = flatpak_target(exec_argv)
    except ValueError:
        flatpak = None
    if flatpak is not None:
        is_flatpak = True
        candidates.add(flatpak[1].casefold())
    if app_id:
        candidates.add(app_id.removesuffix(".desktop").casefold())
    if display_name:
        cleaned = display_name.strip().casefold()
        candidates.add(cleaned)
        candidates.add(cleaned.replace(" ", ""))

    if candidates & _SELF_IDENTIFIERS:
        return None

    for rule in _SIGNATURE_RULES:
        if candidates & rule.tokens:
            badge = (rule.flatpak_badge or rule.badge) if is_flatpak else rule.badge
            return rule.category, badge, rule.priority
    return None


def _is_true(app, key: str) -> bool:
    if hasattr(app, "get_boolean"):
        try:
            if app.get_boolean(key):
                return True
        except Exception:
            pass
    val = (app.get_string(key) or "").strip().casefold()
    return val == "true"


def discover_shortcuts(apps=None) -> dict[str, tuple[AppShortcut, ...]]:
    """Scan installed desktop applications and group supported VPN/proxy apps by category."""
    if apps is None:
        import gi

        gi.require_version("Gio", "2.0")
        from gi.repository import Gio

        try:
            gi.require_version("GioUnix", "2.0")
            from gi.repository import GioUnix

            desktop_type = GioUnix.DesktopAppInfo
        except (ValueError, ImportError, AttributeError):
            desktop_type = Gio.DesktopAppInfo

        apps = [app for app in Gio.AppInfo.get_all() if isinstance(app, desktop_type)]

    buckets: dict[str, dict[str, tuple[int, AppShortcut]]] = {
        CATEGORY_VPN_APPS: {},
        CATEGORY_SPECIAL: {},
        CATEGORY_PROXY_APPS: {},
    }

    for app in apps:
        try:
            if not app.should_show():
                continue
        except Exception:
            continue
        if _is_true(app, "NoDisplay") or _is_true(app, "Hidden") or _is_true(app, "X-VPNDock-IconAlias"):
            continue
        raw_exec = (app.get_string("Exec") or "").strip()
        if not raw_exec:
            continue
        args = desktop_exec_args(raw_exec)
        if not args:
            continue

        try:
            validate_native(args, desktop=app)
            flatpak = flatpak_target(args)
        except (SandboxedPackageError, ValueError, OSError):
            continue

        app_id = (app.get_id() or "").strip()
        display_name = (app.get_display_name() or "").strip() or Path(args[0]).name
        classified = classify_desktop_entry(app_id, display_name, args, is_flatpak=(flatpak is not None))
        if classified is None:
            continue
        category, badge, priority = classified
        if category not in buckets:
            continue

        key = flatpak[1].casefold() if flatpak is not None else Path(unwrap_env_prefix(args)[0]).name.casefold()
        command = shlex.join(args)
        folder = (app.get_string("Path") or "").strip()
        icon = desktop_app_icon(app)
        terminal = _is_true(app, "Terminal")
        shortcut = AppShortcut(
            name=display_name,
            command=command,
            folder=folder,
            icon=icon,
            category=category,
            badge=badge,
            terminal=terminal,
            is_flatpak=(flatpak is not None),
        )
        existing = buckets[category].get(key)
        if existing is None or (bool(shortcut.icon) and not bool(existing[1].icon)):
            buckets[category][key] = (priority, shortcut)

    return {
        category: tuple(
            entry[1]
            for entry in sorted(items.values(), key=lambda pair: (pair[0], pair[1].name.casefold()))
        )
        for category, items in buckets.items()
    }


def infer_category(command: str) -> str:
    """Infer the UI category matching an arbitrary VPN command or virtual launcher."""
    text = command.strip()
    if not text:
        return CATEGORY_VPN_APPS
    if extract_wireguard_config_path(text) is not None:
        return CATEGORY_WIREGUARD
    if extract_openvpn_command(text) is not None:
        return CATEGORY_OPENVPN

    tokens = command_head_tokens(text)
    if not tokens:
        return CATEGORY_VPN_APPS
    unwrapped = unwrap_env_prefix(tokens)
    if not unwrapped:
        return CATEGORY_VPN_APPS
    exe_name = Path(unwrapped[0]).name.casefold()
    if exe_name == "wireproxy":
        return CATEGORY_WIREGUARD
    if exe_name == "openvpn":
        return CATEGORY_OPENVPN
    try:
        is_flatpak = flatpak_target(tokens) is not None
    except ValueError:
        is_flatpak = False

    classified = classify_desktop_entry("", "", unwrapped, is_flatpak=is_flatpak)
    if classified is not None:
        return classified[0]
    if is_flatpak:
        return CATEGORY_PROXY_APPS
    return CATEGORY_VPN_APPS
