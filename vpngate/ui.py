"""Native GTK interface for the private VPN gateway."""

from collections import deque
from pathlib import Path
import shlex
import signal
import stat
from tempfile import TemporaryDirectory
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Adw, Gdk, GdkPixbuf, Gio, GLib, GObject, Gtk

from . import __version__
from .catalog import (
    ALL_CATEGORIES,
    CATEGORY_OPENVPN,
    CATEGORY_PROXY_APPS,
    CATEGORY_SPECIAL,
    CATEGORY_VPN_APPS,
    CATEGORY_WIREGUARD,
    AppShortcut,
    desktop_app_icon,
    desktop_exec_args,
    discover_shortcuts,
    infer_category,
)
from .core import (
    Config,
    Gateway,
    GatewayError,
    SingBoxMissingError,
    command_head_tokens,
    display_command_name,
    find_sing_box,
    normalize_terminal_input,
)
from .ingress import Upstream
from .openvpn_config import (
    clear_openvpn_auth,
    extract_openvpn_command,
    has_saved_openvpn_auth,
    inspect_ovpn,
    load_openvpn_username,
    openvpn_command,
    save_openvpn_auth,
    summarize_openvpn_info,
)
from .settings import (
    SavedClient,
    Settings,
    load_settings,
    remove_saved_client,
    sanitize_upstream,
    save_settings,
    upsert_saved_client,
)
from .validation import SandboxedPackageError, flatpak_target, unwrap_env_prefix, validate_native
from .wireguard import (
    extract_wireguard_config_path,
    parse_wireguard_config,
    summarize_wireguard_profile,
    wireguard_command,
)

APP_ID = "io.github.vpndock.VpnDock"
STYLE = Path(__file__).with_name("style.css")
ICON = Path(__file__).with_name("vpndock.png")
_CATEGORY_TABS = (
    (CATEGORY_VPN_APPS, "VPN Apps", "network-vpn-symbolic", "General TUN VPN apps (Proton VPN, NordVPN, …)"),
    (CATEGORY_WIREGUARD, "WireGuard", "security-high-symbolic", "Built-in WireGuard .conf runner"),
    (CATEGORY_OPENVPN, "OpenVPN", "dialog-password-symbolic", "1-click OpenVPN .ovpn runner"),
    (CATEGORY_SPECIAL, "Special", "starred-symbolic", "Specialized VPNs (Lantern, Outline, …)"),
    (CATEGORY_PROXY_APPS, "Proxy Apps", "preferences-system-network-proxy-symbolic", "Local SOCKS5/HTTP apps (v2rayN, Carburetor, Throne, …)"),
)
HELP_SECTIONS = (
    (
        "What VPN Dock does",
        (
            ("Isolated VPN box",
             "Runs your VPN client inside private network, mount, PID, D-Bus, and NetworkManager namespaces without changing your host routes."),
            ("Local SOCKS5 & HTTP proxies",
             "Exposes the active VPN connection on 127.0.0.1 (default port 1089, IPv4 TCP) so selected browsers, apps, or tools like Tundock can use it."),
            ("Fail-closed kill switch",
             "Uses private nftables rules so if the VPN disconnects, proxy forwarding stops immediately instead of leaking over your regular connection."),
        ),
    ),
    (
        "5 easy categories",
        (
            ("1. VPN Apps",
             "Auto-detects installed general TUN VPN desktop apps — including Proton VPN, NordVPN, Mullvad, Windscribe, and IVPN — as clickable tiles."),
            ("2. WireGuard (.conf)",
             "Choose any standard WireGuard .conf file to run directly with VPN Dock's built-in sing-box engine (no external wireproxy binary needed)."),
            ("3. OpenVPN (.ovpn)",
             "Choose any .ovpn profile with one click, enter optional username/password saved privately with chmod 600 (or ask in a terminal window), and connect."),
            ("4. Special VPNs & custom commands",
             "Quick shortcuts for specialized circumvention VPN apps such as Lantern, Outline, Cloudflare WARP, and Psiphon — plus Add custom command… to save any custom CLI/terminal VPN launcher directly here."),
            ("5. Proxy Apps",
             "Shortcuts for proxy-based clients that expose a local SOCKS5 or HTTP listener — such as v2rayN, Carburetor (Tor), Throne, Hiddify, NekoBox, and Clash Verge. Portable proxy apps (like v2rayN and Throne) run with a copy-on-write overlay preserving host files and auto-detect local SOCKS5/HTTP listeners when TUN mode is off (VPN interface = auto)."),
        ),
    ),
    (
        "Supported clients & protocols",
        (
            ("Compatible native clients",
             "Native Linux .rpm / .deb or standalone Wayland, X11/XWayland (such as v2rayN and Throne), and CLI clients that create a TUN/WireGuard interface, use NetworkManager, or open a local proxy — including Proton VPN, Lantern, NordVPN, OpenVPN, wireproxy, sing-box, and WireGuard."),
            ("Proton VPN & WireGuard over an upstream SOCKS5 proxy",
             "In Proton VPN Settings → Connection, enable \"Use Proton VPN protocols\" (Smart, WireGuard TCP, or Stealth) or choose OpenVPN (TCP). WireGuard (.conf or wireproxy) and OpenVPN (UDP) automatically use Upstream SOCKS5 when it supports UDP ASSOCIATE; OpenVPN (TCP) (such as Proton .tcp.ovpn) and WireGuard TCP work even over TCP-only SOCKS5 proxies."),
            ("Flatpak local-proxy apps",
             "Standard Flatpak apps that expose a local SOCKS5 or HTTP proxy (such as Carburetor / Tor) appear under Proxy Apps and run cleanly when VPN interface is set to auto. Flatpak apps cannot create TUN/WireGuard interfaces because Flatpak's sandbox removes those privileges."),
            ("Unsupported packages",
             "Snap packages, portal wrappers (flatpak-spawn), container wrappers (distrobox), and browser extensions are blocked because they cannot safely run inside VPN Dock's isolated namespace."),
        ),
    ),
    (
        "CLI & terminal VPN guides",
        (
            ("wireproxy & custom terminal commands",
             "Prefer the WireGuard tab for standard .conf files, or open Special → Add custom command… and save commands such as cd /path/to/WireProxy && ./wireproxy --config \"/path/to/profile.conf\". VPN Dock extracts the cd directory into Working folder, mounts referenced config files read-only inside the sandbox, and saves your shortcut inside Special."),
            ("OpenVPN hooks & kernel DCO compatibility",
             "Both the 1-click OpenVPN tab and manual openvpn commands automatically supply benign no-op /etc/openvpn/update-resolv-conf and update-systemd-resolved hooks, automatically disable incompatible kernel DCO (--disable-dco) inside rootless namespaces, recognize both tun and ovpn DCO interfaces, and support Run in terminal window or --auth-user-pass auth.txt (chmod 600)."),
            ("Upstream SOCKS5: TCP vs UDP (WireGuard & OpenVPN)",
             "Standard WireGuard servers only speak UDP. When an Upstream SOCKS5 address is set, VPN Dock probes SOCKS5 UDP ASSOCIATE automatically: if supported, WireGuard and OpenVPN (UDP) traverse Upstream SOCKS5 directly. If Activity log reports TCP-only (e.g. Tor or ssh -D), use OpenVPN TCP (.tcp.ovpn), Proton WireGuard TCP / Stealth, or leave Upstream SOCKS5 empty for direct mode."),
        ),
    ),
    (
        "Profiles, sign-in persistence & troubleshooting",
        (
            ("Saved profiles & persistent device identity",
             "Each VPN client keeps its own isolated profile, cache, keyring, and stable private device machine-id under ~/.config/vpndock/, so sign-ins in apps like Lantern, Proton VPN, and NordVPN persist across launches without touching host configs."),
            ("Private OpenVPN credentials & settings",
             "Non-secret UI preferences, saved shortcuts, and sanitized upstream addresses (without proxy credentials) are stored in ~/.config/vpndock/settings.json. Saved OpenVPN logins are kept separately with mode 0600 inside ~/.config/vpndock/openvpn-auth/ and never written to settings.json."),
            ("Activity log",
             "Expand Activity log at the bottom of the main window to inspect live VPN, NetworkManager, and proxy messages if a connection fails."),
        ),
    ),
)


def _desktop_app_type():
    try:
        gi.require_version("GioUnix", "2.0")
        from gi.repository import GioUnix

        return GioUnix.DesktopAppInfo
    except (ValueError, ImportError, AttributeError):
        return Gio.DesktopAppInfo


def app_icon(size):
    pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(ICON), size, size, True)
    return Gtk.Image.new_from_paintable(Gdk.Texture.new_for_pixbuf(pixbuf))


def client_icon_widget(icon_name, size=18):
    image = None
    if icon_name:
        path = Path(icon_name)
        if path.is_file():
            try:
                pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(path), size, size, True)
                image = Gtk.Image.new_from_paintable(Gdk.Texture.new_for_pixbuf(pixbuf))
            except GLib.Error:
                image = None
        else:
            display = Gdk.Display.get_default()
            if display is None or Gtk.IconTheme.get_for_display(display).has_icon(icon_name):
                image = Gtk.Image.new_from_icon_name(icon_name)
    if image is None:
        image = Gtk.Image.new_from_icon_name("network-vpn-symbolic")
    image.set_pixel_size(size)
    return image


def label(text, css_class=None, *, wrap=False):
    widget = Gtk.Label(label=text, xalign=0, wrap=wrap)
    if css_class:
        widget.add_css_class(css_class)
    return widget


def stack(*children, spacing=0):
    panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)
    for child in children:
        panel.append(child)
    return panel


def row(*children, spacing=0):
    panel = Gtk.Box(spacing=spacing)
    for child in children:
        panel.append(child)
    return panel


def action_button(text, icon):
    return Gtk.Button(child=Adw.ButtonContent(label=text, icon_name=icon))


def _clear_container(container):
    while child := container.get_first_child():
        container.remove(child)


class Activity:
    """Collect output from workers and update GTK in bounded batches."""

    max_lines = 300

    def __init__(self):
        self.buffer = Gtk.TextBuffer()
        self.view = Gtk.TextView(
            buffer=self.buffer, editable=False, cursor_visible=False,
            monospace=True, wrap_mode=Gtk.WrapMode.CHAR,
            left_margin=10, right_margin=10, top_margin=8, bottom_margin=8,
        )
        self.scroll = Gtk.ScrolledWindow(
            child=self.view, min_content_height=148, hscrollbar_policy=Gtk.PolicyType.NEVER,
        )
        self.scroll.add_css_class("activity-console")
        self._end = self.buffer.create_mark(None, self.buffer.get_end_iter(), False)
        self._pending = deque(maxlen=self.max_lines)
        self._lock = threading.Lock()
        self._flush_source = 0

    def append(self, source, line):
        message = f"[{source}] {line.rstrip()}".replace("\r", " ").replace("\n", " ").replace("\0", "")
        if len(message) > 2048:
            message = message[:2047] + "…"
        with self._lock:
            self._pending.append(message)
            if not self._flush_source:
                self._flush_source = GLib.timeout_add(80, self._flush)

    def _flush(self):
        with self._lock:
            batch = "\n".join(self._pending) + "\n"
            self._pending.clear()
            self._flush_source = 0
        adjustment = self.scroll.get_vadjustment()
        follow = adjustment.get_upper() - adjustment.get_page_size() - adjustment.get_value() < 12
        self.buffer.insert(self.buffer.get_end_iter(), batch)
        overflow = self.buffer.get_line_count() - self.max_lines - 1
        if overflow > 0:
            _, cutoff = self.buffer.get_iter_at_line(overflow)
            self.buffer.delete(self.buffer.get_start_iter(), cutoff)
        if follow:
            self.show_latest()
        return GLib.SOURCE_REMOVE

    def show_latest(self):
        self.view.scroll_to_mark(self._end, 0.0, True, 0.0, 1.0)


def _sibling_app_icon(command: str) -> str:
    """Return a sibling .svg/.png icon matching the executable stem for portable apps, else ''."""
    tokens = unwrap_env_prefix(command_head_tokens(command))
    if not tokens:
        return ""
    try:
        exe = Path(tokens[0]).expanduser()
        if not exe.is_file():
            return ""
        stem = exe.stem.casefold()
        candidates = []
        for entry in exe.parent.iterdir():
            if entry.is_symlink():
                continue
            if entry.suffix.casefold() not in {".png", ".svg"} or entry.stem.casefold() != stem:
                continue
            info = entry.lstat()
            if stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 512 * 1024:
                candidates.append(entry)
    except OSError:
        return ""
    if not candidates:
        return ""
    candidates.sort(key=lambda path: (0 if path.suffix.casefold() == ".svg" else 1, path.name))
    return str(candidates[0])


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="VPN Dock", default_width=820, default_height=720)
        self.set_size_request(590, 480)
        self.add_css_class("vpn-dock")
        self._stop = None
        self._gateway = None
        self._closing = False
        self._confirmation = None
        self._help_window = None
        self._state = None
        self._ready_once = False
        self._saved = load_settings()
        self._saved_clients = self._saved.saved_clients
        self._command = self._saved.command.strip()
        self._folder = self._saved.folder
        self._interface = self._saved.interface or "auto"
        self._run_in_terminal = bool(self._saved.terminal)
        self._desktop_icons = None
        self._syncing_ui = False
        self._loaded_ovpn_path = None
        self._shortcuts_by_category = {}
        self.connect("close-request", self._close_requested)

        self.overlay = Adw.ToastOverlay()
        self.set_content(self.overlay)
        header = Adw.HeaderBar()
        header.add_css_class("dock-header")
        title = label("VPN Dock", "dock-wordmark")
        version_badge = label(f"v{__version__}", "version-pill")
        header.set_title_widget(row(app_icon(24), title, version_badge, spacing=7))
        help_button = action_button("Help", "help-browser-symbolic")
        help_button.set_tooltip_text("How VPN Dock works and supported clients")
        help_button.connect("clicked", self._show_help)
        header.pack_end(help_button)

        intro_title = label("VPN to local proxy", "dock-headline", wrap=True)
        intro_copy = label(
            "Start a VPN in a private network and connect apps through its loopback proxy.",
            "hero-copy", wrap=True,
        )
        intro_text = stack(intro_title, intro_copy, spacing=6)
        intro_text.set_hexpand(True)
        mark = app_icon(58)
        mark.set_valign(Gtk.Align.CENTER)
        intro = row(intro_text, mark, spacing=14)
        intro.add_css_class("dock-hero")

        self.status_dot = Gtk.Box()
        self.status_dot.set_size_request(10, 10)
        self.status_dot.set_halign(Gtk.Align.CENTER)
        self.status_dot.set_valign(Gtk.Align.CENTER)
        self.status_dot.add_css_class("status-dot")
        self.status_title = label("", "status-title")
        self.status_detail = label("", "dock-muted", wrap=True)
        status_text = stack(self.status_title, self.status_detail, spacing=4)
        status_text.set_hexpand(True)
        self.spinner = Gtk.Spinner()
        self.spinner.set_valign(Gtk.Align.CENTER)
        self.spinner.set_visible(False)
        self.state_panel = row(self.status_dot, status_text, self.spinner, spacing=13)
        self.state_panel.add_css_class("dock-card")
        self.state_panel.add_css_class("status-panel")

        # Card 1: 5-category client chooser + connection settings + collapsible Advanced section.
        self._build_client_widgets()

        self.endpoints = {}
        endpoint_rows = [
            self._endpoint_row("SOCKS5", "socks5"),
            self._endpoint_row("HTTP CONNECT", "http"),
        ]
        endpoints = stack(label("Local proxy addresses", "section-title"), *endpoint_rows, spacing=8)
        endpoints.add_css_class("dock-card")
        self.port.connect("value-changed", self._update_addresses)
        self._update_addresses()

        self.activity = Activity()
        self.activity_row = Adw.ExpanderRow(title="Activity log", subtitle="VPN and proxy messages")
        self.activity_row.add_row(self.activity.scroll)
        self.activity_row.connect("notify::expanded", self._activity_expanded)
        activity_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        activity_list.add_css_class("boxed-list")
        activity_list.add_css_class("activity-list")
        activity_list.append(self.activity_row)

        content = stack(intro, self.state_panel, self.config, endpoints, activity_list, spacing=12)
        content.add_css_class("dock-content")
        clamp = Adw.Clamp(maximum_size=820, tightening_threshold=740, child=content)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True, child=clamp)

        self.start_button = action_button("Start", "media-playback-start-symbolic")
        self.start_button.add_css_class("dock-start")
        self.start_button.add_css_class("suggested-action")
        self.start_button.connect("clicked", self._toggle_gateway)
        footer = row(Gtk.Box(hexpand=True), self.start_button)
        footer.add_css_class("dock-footer")
        self.overlay.set_child(stack(header, scroll, footer))

        self.refresh_shortcuts()
        self.set_category(self._initial_category())
        self._sync_selection_ui()
        initial_detail = ("VPN client selected. Start when ready."
                          if self._command else "Choose a VPN app, proxy app, or config file to start.")
        self._set_status("idle", "Idle", initial_detail)

    def _build_client_widgets(self):
        client_title = label("Choose VPN", "section-title")
        self.selected_icon_holder = Gtk.Box()
        self.selected_label = label("None selected")
        self.selected_badge = row(self.selected_icon_holder, self.selected_label, spacing=6)
        self.selected_badge.set_valign(Gtk.Align.CENTER)
        self.selected_badge.add_css_class("selected-pill")
        spacer = Gtk.Box(hexpand=True)
        compatibility = action_button("Compatibility", "help-browser-symbolic")
        compatibility.connect("clicked", self._compatibility)

        self.category_buttons = {}
        self.category_bar = Gtk.Box(spacing=0)
        self.category_bar.add_css_class("linked")
        self.category_bar.add_css_class("category-bar")
        first_tab = None
        for key, title, icon_name, tooltip in _CATEGORY_TABS:
            btn = Gtk.ToggleButton()
            btn.add_css_class("category-tab")
            btn.set_hexpand(True)
            btn.set_tooltip_text(tooltip)
            btn.set_child(row(Gtk.Image.new_from_icon_name(icon_name), label(title), spacing=5))
            btn.get_child().set_halign(Gtk.Align.CENTER)
            if first_tab is None:
                first_tab = btn
            else:
                btn.set_group(first_tab)
            btn.connect("toggled", self._on_category_toggled, key)
            self.category_buttons[key] = btn
            self.category_bar.append(btn)

        self.category_stack = Gtk.Stack(
            transition_type=Gtk.StackTransitionType.CROSSFADE,
            transition_duration=140,
            vhomogeneous=False,
        )

        # Page 1: VPN Apps (General TUN clients)
        self.vpn_apps_box = self._shortcut_flowbox()
        self.vpn_apps_empty = label(
            "No known TUN VPN desktop apps detected. Use All installed apps or Browse below to add one.",
            "dock-muted", wrap=True,
        )
        self.vpn_apps_saved_box = self._pill_flowbox()
        vpn_all_btn = action_button("All installed apps…", "view-grid-symbolic")
        vpn_all_btn.connect("clicked", self._installed_apps)
        vpn_browse_btn = action_button("Browse executable…", "document-open-symbolic")
        vpn_browse_btn.connect("clicked", self._browse_executable)
        vpn_page = stack(
            label("Desktop VPN apps (Proton VPN, NordVPN, Mullvad, etc.) that create a private TUN or WireGuard interface.",
                  "dock-muted", wrap=True),
            self.vpn_apps_box,
            self.vpn_apps_empty,
            self.vpn_apps_saved_box,
            row(vpn_all_btn, vpn_browse_btn, spacing=8),
            spacing=8,
        )
        self.category_stack.add_named(vpn_page, CATEGORY_VPN_APPS)

        # Page 2: WireGuard (.conf)
        self.wg_choose_btn = action_button("Choose .conf file…", "document-open-symbolic")
        self.wg_choose_btn.add_css_class("suggested-action")
        self.wg_choose_btn.connect("clicked", self._browse_wireguard)
        self.wg_info_title = label("", "endpoint-name", wrap=True)
        self.wg_info_detail = label("", "dock-muted", wrap=True)
        self.wg_info_box = stack(
            row(Gtk.Image.new_from_icon_name("security-high-symbolic"), self.wg_info_title, spacing=8),
            self.wg_info_detail,
            label("Uses VPN Dock's built-in sing-box WireGuard engine (works directly, or over Upstream SOCKS5 with UDP ASSOCIATE).",
                  "dock-muted", wrap=True),
            spacing=4,
        )
        self.wg_info_box.add_css_class("config-summary-card")
        self.wg_info_box.set_visible(False)
        self.wg_saved_box = self._pill_flowbox()
        wg_page = stack(
            label("Select a standard WireGuard .conf file to run directly without needing wireproxy.",
                  "dock-muted", wrap=True),
            row(self.wg_choose_btn, spacing=8),
            self.wg_info_box,
            self.wg_saved_box,
            spacing=8,
        )
        self.category_stack.add_named(wg_page, CATEGORY_WIREGUARD)

        # Page 3: OpenVPN (.ovpn)
        self.ovpn_choose_btn = action_button("Choose .ovpn file…", "document-open-symbolic")
        self.ovpn_choose_btn.add_css_class("suggested-action")
        self.ovpn_choose_btn.connect("clicked", self._browse_ovpn)
        self.ovpn_info_title = label("", "endpoint-name", wrap=True)
        self.ovpn_info_detail = label("", "dock-muted", wrap=True)
        self.ovpn_info_box = stack(
            row(Gtk.Image.new_from_icon_name("dialog-password-symbolic"), self.ovpn_info_title, spacing=8),
            self.ovpn_info_detail,
            spacing=4,
        )
        self.ovpn_info_box.add_css_class("config-summary-card")
        self.ovpn_info_box.set_visible(False)

        self.ovpn_ask_terminal = Gtk.CheckButton(label="Ask for credentials in a terminal window instead")
        self.ovpn_ask_terminal.connect("toggled", self._on_ovpn_ask_toggled)
        self.ovpn_username = Gtk.Entry(placeholder_text="OpenVPN username", hexpand=True)
        self.ovpn_password = Gtk.PasswordEntry(
            placeholder_text="OpenVPN password", show_peek_icon=True, hexpand=True,
        )
        self.ovpn_password.connect("activate", self._toggle_gateway)
        self.ovpn_save_auth_btn = action_button("Save login", "document-save-symbolic")
        self.ovpn_save_auth_btn.connect("clicked", self._save_ovpn_credentials_clicked)
        self.ovpn_clear_auth_btn = action_button("Clear", "user-trash-symbolic")
        self.ovpn_clear_auth_btn.connect("clicked", self._clear_ovpn_credentials_clicked)
        self.ovpn_clear_auth_btn.set_visible(False)
        self.ovpn_auth_status = label("", "dock-muted", wrap=True)
        self.ovpn_creds_fields = stack(
            row(self.ovpn_username, self.ovpn_password, spacing=8),
            row(self.ovpn_save_auth_btn, self.ovpn_clear_auth_btn, self.ovpn_auth_status, spacing=8),
            spacing=6,
        )
        self.ovpn_auth_box = stack(
            label("OpenVPN sign-in (auth-user-pass)", "field-name"),
            self.ovpn_ask_terminal,
            self.ovpn_creds_fields,
            spacing=6,
        )
        self.ovpn_auth_box.add_css_class("config-auth-box")
        self.ovpn_auth_box.set_visible(False)
        self.ovpn_saved_box = self._pill_flowbox()
        ovpn_page = stack(
            label("Select an OpenVPN .ovpn file (DNS hooks and rootless DCO bypass are configured automatically).",
                  "dock-muted", wrap=True),
            row(self.ovpn_choose_btn, spacing=8),
            self.ovpn_info_box,
            self.ovpn_auth_box,
            self.ovpn_saved_box,
            spacing=8,
        )
        self.category_stack.add_named(ovpn_page, CATEGORY_OPENVPN)

        # Page 4: Special VPNs & custom commands (Lantern, Outline, Psiphon, custom CLI/terminal)
        self.special_apps_box = self._shortcut_flowbox()
        self.special_apps_empty = label(
            "No specialized VPN apps detected. Use Add custom command… below to save any CLI or terminal VPN command here.",
            "dock-muted", wrap=True,
        )
        self.special_apps_saved_box = self._pill_flowbox()
        self.custom_cmd_btn = action_button("Add custom command…", "utilities-terminal-symbolic")
        self.custom_cmd_btn.set_tooltip_text("Save and run a custom CLI or terminal VPN command inside Special")
        self.custom_cmd_btn.connect("clicked", self._custom_command_dialog)
        special_browse_btn = action_button("Browse executable…", "document-open-symbolic")
        special_browse_btn.connect("clicked", self._browse_executable)
        special_all_btn = action_button("All installed apps…", "view-grid-symbolic")
        special_all_btn.connect("clicked", self._installed_apps)
        special_page = stack(
            label("Specialized VPNs (such as Lantern) and saved custom CLI / terminal commands.",
                  "dock-muted", wrap=True),
            self.special_apps_box,
            self.special_apps_empty,
            self.special_apps_saved_box,
            row(self.custom_cmd_btn, special_browse_btn, special_all_btn, spacing=8),
            spacing=8,
        )
        self.category_stack.add_named(special_page, CATEGORY_SPECIAL)

        # Page 5: Proxy Apps (v2rayN, Carburetor, Throne, Hiddify, NekoBox, Clash Verge)
        self.proxy_apps_box = self._shortcut_flowbox()
        self.proxy_apps_empty = label(
            "No installed proxy-app desktop entries found yet. Click Browse proxy app… to add v2rayN, Throne, or another client.",
            "dock-muted", wrap=True,
        )
        self.proxy_saved_box = self._pill_flowbox()
        proxy_browse_btn = action_button("Browse proxy app…", "document-open-symbolic")
        proxy_browse_btn.set_tooltip_text("Add a portable proxy client such as v2rayN or Throne")
        proxy_browse_btn.connect("clicked", self._browse_proxy_app)
        proxy_all_btn = action_button("All installed apps…", "view-grid-symbolic")
        proxy_all_btn.connect("clicked", self._installed_apps)
        proxy_page = stack(
            label("Local SOCKS5/HTTP proxy apps (v2rayN, Carburetor / Tor, Throne, Hiddify, NekoBox). Runs cleanly with VPN interface = auto.",
                  "dock-muted", wrap=True),
            self.proxy_apps_box,
            self.proxy_apps_empty,
            self.proxy_saved_box,
            row(proxy_browse_btn, proxy_all_btn, spacing=8),
            spacing=8,
        )
        self.category_stack.add_named(proxy_page, CATEGORY_PROXY_APPS)

        # Connection settings
        self.port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.port.set_value(self._saved.port)
        self.port.set_numeric(True)
        self.port.set_hexpand(True)
        port_field = stack(label("Local port", "field-name"), self.port, spacing=6)

        self.upstream = Gtk.Entry(placeholder_text="socks5://127.0.0.1:8083", hexpand=True)
        self.upstream.add_css_class("dock-code")
        self.upstream.set_text(self._saved.upstream)
        upstream_field = stack(label("Upstream SOCKS5 (optional)", "field-name"), self.upstream, spacing=6)
        upstream_field.set_hexpand(True)

        header_row = row(client_title, self.selected_badge, spacer, compatibility, spacing=8)
        self.config = stack(
            header_row,
            self.category_bar,
            self.category_stack,
            row(port_field, upstream_field, spacing=12),
            spacing=10,
        )
        self.config.add_css_class("dock-card")

    @staticmethod
    def _shortcut_flowbox():
        return Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE, row_spacing=8, column_spacing=8, homogeneous=False,
        )

    @staticmethod
    def _pill_flowbox():
        return Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE, row_spacing=6, column_spacing=6, homogeneous=False,
        )

    def refresh_shortcuts(self):
        """Re-scan installed desktop entries into categorized UI shortcuts."""
        self._shortcuts_by_category = discover_shortcuts()
        self._rebuild_shortcut_boxes()

    def set_category(self, category: str):
        """Switch the active VPN category tab."""
        target = category if category in self.category_buttons else CATEGORY_VPN_APPS
        self._syncing_ui = True
        try:
            self.category_buttons[target].set_active(True)
            self.category_stack.set_visible_child_name(target)
        finally:
            self._syncing_ui = False

    def _on_category_toggled(self, button, category):
        if self._syncing_ui or not button.get_active():
            return
        self.category_stack.set_visible_child_name(category)

    def _category_for_command(self, cmd: str) -> str:
        cleaned = cmd.strip()
        if not cleaned:
            return CATEGORY_VPN_APPS
        for saved in self._saved_clients:
            if saved.command.strip() == cleaned and saved.category in ALL_CATEGORIES:
                return saved.category
        return infer_category(cleaned)

    def _initial_category(self) -> str:
        return self._category_for_command(self._command)

    def _endpoint_row(self, title, scheme):
        address = label("", "endpoint-address", wrap=True)
        address.set_selectable(True)
        self.endpoints[scheme] = address
        copy = action_button("Copy", "edit-copy-symbolic")
        copy.set_tooltip_text(f"Copy {title} proxy address")
        copy.set_valign(Gtk.Align.CENTER)
        copy.connect("clicked", self._copy_endpoint, scheme, title)
        details = stack(label(title, "endpoint-name"), address, spacing=4)
        details.set_hexpand(True)
        item = row(details, copy, spacing=12)
        item.add_css_class("endpoint-card")
        return item

    def _update_addresses(self, *_):
        port = self.port.get_value_as_int()
        for scheme, address in self.endpoints.items():
            address.set_text(f"{scheme}://127.0.0.1:{port}")

    def _copy_endpoint(self, button, scheme, title):
        address = self.endpoints[scheme].get_text()
        button.get_clipboard().set(GObject.Value(str, address))
        self.overlay.add_toast(Adw.Toast(title=f"{title} address copied."))

    def _compatibility(self, *_):
        self._show_help()

    def _show_help(self, *_):
        if self._help_window is not None:
            self._help_window.present()
            return
        help_window = Adw.Window(
            title="VPN Dock Help", transient_for=self, modal=True,
            default_width=620, default_height=680,
        )
        help_window.add_css_class("vpn-dock")
        help_header = Adw.HeaderBar(show_end_title_buttons=True)
        help_header.add_css_class("dock-header")
        help_header.set_title_widget(row(
            label("Help", "dock-wordmark"),
            label(f"v{__version__}", "version-pill"),
            spacing=7,
        ))

        sections = []
        for section_title, items in HELP_SECTIONS:
            item_widgets = []
            for lead, detail in items:
                item = Gtk.Label(xalign=0, wrap=True)
                item.set_selectable(True)
                item.set_markup(
                    f"<b>{GLib.markup_escape_text(lead)}:</b> {GLib.markup_escape_text(detail)}"
                )
                item.add_css_class("help-item")
                item_widgets.append(item)
            card = stack(label(section_title, "section-title"), *item_widgets, spacing=8)
            card.add_css_class("dock-card")
            card.add_css_class("help-card")
            sections.append(card)

        body = stack(*sections, spacing=10)
        body.add_css_class("help-content")
        clamp = Adw.Clamp(maximum_size=640, child=body)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True, child=clamp)

        close_button = Gtk.Button(label="Close")
        close_button.connect("clicked", lambda *_: help_window.close())
        footer = row(Gtk.Box(hexpand=True), close_button)
        footer.add_css_class("dock-footer")
        help_window.set_content(stack(help_header, scroll, footer))

        key_controller = Gtk.EventControllerKey()

        def on_key(_, keyval, _keycode, _state):
            if keyval == Gdk.KEY_Escape:
                help_window.close()
                return True
            return False

        key_controller.connect("key-pressed", on_key)
        help_window.add_controller(key_controller)

        def on_close(*_):
            self._help_window = None
            return False

        help_window.connect("close-request", on_close)
        self._help_window = help_window
        help_window.present()

    def show_error_dialog(self, title, error):
        self._set_status("error", title, str(error))
        dialog = Adw.MessageDialog(transient_for=self, heading=title, body=str(error))
        dialog.add_response("close", "Close")
        dialog.set_close_response("close")
        dialog.present()

    def _desktop_catalog(self):
        if self._desktop_icons is None:
            catalog = {}
            desktop_type = _desktop_app_type()
            for app in Gio.AppInfo.get_all():
                if not isinstance(app, desktop_type):
                    continue
                parts = desktop_exec_args(app.get_string("Exec") or "")
                if not parts:
                    continue
                icon = desktop_app_icon(app)
                display = app.get_display_name() or ""
                try:
                    flatpak = flatpak_target(parts)
                except ValueError:
                    flatpak = None
                if flatpak is not None:
                    catalog.setdefault(flatpak[1], (display, icon))
                else:
                    basename = Path(parts[0]).name
                    if basename and basename not in catalog:
                        catalog[basename] = (display, icon)
            self._desktop_icons = catalog
        return self._desktop_icons

    def _lookup_client_metadata(self, command):
        if extract_wireguard_config_path(command) is not None:
            return display_command_name(command), "security-high-symbolic"
        if extract_openvpn_command(command) is not None:
            return display_command_name(command), "dialog-password-symbolic"
        tokens = command_head_tokens(command)
        if not tokens:
            return "", ""
        try:
            flatpak = flatpak_target(tokens)
        except ValueError:
            flatpak = None
        key = flatpak[1] if flatpak is not None else Path(tokens[0]).name
        name, icon = self._desktop_catalog().get(key, ("", ""))
        if not icon and flatpak is None:
            icon = _sibling_app_icon(command)
        return name, icon

    def _build_shortcut_tile(self, item: AppShortcut, active_cmd: str):
        tile = Gtk.Box(spacing=4)
        tile.add_css_class("shortcut-tile")
        if item.command.strip() == active_cmd:
            tile.add_css_class("active")

        name_lbl = label(item.name, "shortcut-name")
        badge_lbl = label(item.badge, "shortcut-badge")
        select = Gtk.Button(has_frame=False, hexpand=True)
        select.add_css_class("shortcut-select")
        select.set_tooltip_text(item.command)
        select.set_child(row(client_icon_widget(item.icon, 26), stack(name_lbl, badge_lbl, spacing=1), spacing=10))
        select.connect("clicked", self._select_shortcut, item)

        launch = Gtk.Button.new_from_icon_name("media-playback-start-symbolic")
        launch.set_has_frame(False)
        launch.add_css_class("shortcut-launch")
        launch.set_valign(Gtk.Align.CENTER)
        launch.set_tooltip_text(f"Connect with {item.name}")
        launch.connect("clicked", self._launch_shortcut, item)

        tile.append(select)
        tile.append(launch)
        return tile

    def _build_saved_pill(self, item: SavedClient, active_cmd: str):
        pill = Gtk.Box(spacing=2)
        pill.add_css_class("saved-vpn-pill")
        if item.command.strip() == active_cmd:
            pill.add_css_class("active")
        select = Gtk.Button(has_frame=False)
        select.add_css_class("saved-vpn-select")
        select.set_tooltip_text(item.command)
        select.set_child(row(client_icon_widget(item.icon, 18), label(item.name), spacing=6))
        select.connect("clicked", self._select_saved_client, item)
        launch = Gtk.Button.new_from_icon_name("media-playback-start-symbolic")
        launch.set_has_frame(False)
        launch.add_css_class("saved-vpn-launch")
        launch.set_tooltip_text(f"Connect with {item.name}")
        launch.connect("clicked", self._launch_saved_client, item)
        remove = Gtk.Button.new_from_icon_name("window-close-symbolic")
        remove.set_has_frame(False)
        remove.add_css_class("saved-vpn-remove")
        remove.set_tooltip_text(f"Remove {item.name}")
        remove.connect("clicked", self._remove_saved_client, item.command)
        pill.append(select)
        pill.append(launch)
        pill.append(remove)
        return pill

    def _rebuild_shortcut_boxes(self):
        active_cmd = self._command
        pairs = (
            (self.vpn_apps_box, self.vpn_apps_empty, CATEGORY_VPN_APPS),
            (self.special_apps_box, self.special_apps_empty, CATEGORY_SPECIAL),
            (self.proxy_apps_box, self.proxy_apps_empty, CATEGORY_PROXY_APPS),
        )
        for box, empty_lbl, category in pairs:
            _clear_container(box)
            items = self._shortcuts_by_category.get(category, ())
            for item in items:
                box.append(self._build_shortcut_tile(item, active_cmd))
            box.set_visible(bool(items))
            known = {item.command.strip() for item in items}
            has_saved = any(
                (c.category or infer_category(c.command)) == category and c.command.strip() not in known
                for c in self._saved_clients
            )
            empty_lbl.set_visible(not items and not has_saved)

    def _rebuild_saved_clients(self):
        active_cmd = self._command
        category_boxes = (
            (self.vpn_apps_saved_box, CATEGORY_VPN_APPS),
            (self.wg_saved_box, CATEGORY_WIREGUARD),
            (self.ovpn_saved_box, CATEGORY_OPENVPN),
            (self.special_apps_saved_box, CATEGORY_SPECIAL),
            (self.proxy_saved_box, CATEGORY_PROXY_APPS),
        )
        for box, category in category_boxes:
            _clear_container(box)
            known = {s.command.strip() for s in self._shortcuts_by_category.get(category, ())}
            matches = [
                item for item in self._saved_clients
                if (item.category or infer_category(item.command)) == category and item.command.strip() not in known
            ]
            for item in matches:
                box.append(self._build_saved_pill(item, active_cmd))
            box.set_visible(bool(matches))

    def _select_shortcut(self, _, item: AppShortcut):
        self._save_client(
            item.command,
            item.folder,
            name=item.name,
            icon=item.icon,
            terminal=item.terminal,
            category=item.category,
        )

    def _launch_shortcut(self, _, item: AppShortcut):
        self._select_shortcut(None, item)
        if self._stop is None:
            self._toggle_gateway()

    def _select_saved_client(self, _, item: SavedClient):
        category = item.category or infer_category(item.command)
        self._save_client(
            item.command,
            item.folder,
            name=item.name,
            icon=item.icon,
            terminal=item.terminal,
            category=category,
        )
        self.set_category(category)

    def _launch_saved_client(self, _, item: SavedClient):
        self._select_saved_client(None, item)
        if self._stop is None:
            self._toggle_gateway()

    def _remove_saved_client(self, _, command):
        self._saved_clients = remove_saved_client(self._saved_clients, command)
        self._sync_selection_ui()
        self._persist_settings()

    def _record_saved_client(self, command, folder, *, name=None, icon=None, terminal=None, category=None):
        cleaned = command.strip()
        if not cleaned:
            return
        entry_name = (name or "").strip()
        entry_icon = (icon or "").strip()
        if not entry_name or not entry_icon:
            fallback_name, fallback_icon = self._lookup_client_metadata(cleaned)
            if not entry_name and not any(c.command.strip() == cleaned for c in self._saved_clients):
                entry_name = fallback_name
            if not entry_icon:
                entry_icon = fallback_icon
        entry_terminal = self._run_in_terminal if terminal is None else bool(terminal)
        resolved_category = category or self._category_for_command(cleaned)
        self._saved_clients = upsert_saved_client(
            self._saved_clients,
            SavedClient(
                name=entry_name,
                command=cleaned,
                folder=folder,
                icon=entry_icon,
                terminal=entry_terminal,
                category=resolved_category,
            ),
            terminal=entry_terminal,
            category=resolved_category,
        )

    def _persist_settings(self):
        raw_upstream = self.upstream.get_text().strip()
        sanitized_upstream = sanitize_upstream(raw_upstream)
        upstream = self._saved.upstream if sanitized_upstream is None else sanitized_upstream
        updated = Settings(
            command=self._command,
            folder=self._folder,
            interface=self._interface.strip() or "auto",
            port=self.port.get_value_as_int(),
            upstream=upstream,
            saved_clients=self._saved_clients,
            terminal=self._run_in_terminal,
        )
        if updated != self._saved:
            try:
                save_settings(updated)
            except (OSError, ValueError):
                pass
            else:
                self._saved = updated

    def _save_client(self, command, folder, *, name=None, icon=None, terminal=None, category=None, interface=None):
        cleaned = command.strip()
        self._command = cleaned
        self._folder = folder
        tokens = command_head_tokens(cleaned)
        try:
            is_flatpak = flatpak_target(tokens) is not None
        except ValueError:
            is_flatpak = False
        is_wg = extract_wireguard_config_path(cleaned) is not None
        resolved_cat = category or self._category_for_command(cleaned)
        if interface is not None:
            self._interface = interface.strip() or "auto"
        elif is_flatpak or is_wg or resolved_cat == CATEGORY_PROXY_APPS:
            self._interface = "auto"
        else:
            self._interface = "auto"
        if is_flatpak or is_wg:
            self._run_in_terminal = False
        elif terminal is not None:
            self._run_in_terminal = bool(terminal)

        self._record_saved_client(
            cleaned, folder, name=name, icon=icon, terminal=self._run_in_terminal, category=resolved_cat,
        )
        self._sync_selection_ui()
        self._persist_settings()
        if self._state == "error":
            self._set_status("idle", "Idle", "VPN client selected. Start when ready.")

    def _sync_selection_ui(self):
        cmd = self._command
        self._rebuild_shortcut_boxes()
        self._rebuild_saved_clients()
        self._sync_selected_badge(cmd)
        self._sync_wireguard_panel(cmd)
        self._sync_openvpn_panel(cmd)
        self._sync_start_label(cmd)

    def _friendly_client_info(self, cmd: str) -> tuple[str, str]:
        if not cmd:
            return "None selected", "network-vpn-symbolic"
        for shortcut in (item for group in self._shortcuts_by_category.values() for item in group):
            if shortcut.command.strip() == cmd:
                return shortcut.name, shortcut.icon
        for saved in self._saved_clients:
            if saved.command.strip() == cmd:
                return saved.name, saved.icon
        name, icon = self._lookup_client_metadata(cmd)
        return (name or display_command_name(cmd) or cmd), icon

    def _sync_selected_badge(self, cmd: str):
        _clear_container(self.selected_icon_holder)
        name, icon = self._friendly_client_info(cmd)
        self.selected_icon_holder.append(client_icon_widget(icon, 16))
        self.selected_label.set_text(name)
        if cmd:
            self.selected_badge.remove_css_class("empty")
        else:
            self.selected_badge.add_css_class("empty")

    def _sync_start_label(self, cmd: str):
        if self._stop is not None:
            return
        content = self.start_button.get_child()
        if not cmd:
            content.set_label("Start")
            return
        name, _ = self._friendly_client_info(cmd)
        if len(name) > 22:
            name = name[:21] + "…"
        content.set_label(f"Start {name}")

    def _sync_wireguard_panel(self, cmd: str):
        wg_path = extract_wireguard_config_path(cmd)
        if not wg_path:
            self.wg_info_box.set_visible(False)
            return
        resolved = Path(wg_path).expanduser()
        self.wg_info_title.set_text(resolved.name)
        try:
            profile = parse_wireguard_config(resolved)
        except (ValueError, OSError) as error:
            self.wg_info_detail.set_text(str(error))
        else:
            self.wg_info_detail.set_text(summarize_wireguard_profile(profile))
        self.wg_info_box.set_visible(True)

    def _sync_openvpn_panel(self, cmd: str):
        ovpn = extract_openvpn_command(cmd)
        if ovpn is None:
            self.ovpn_info_box.set_visible(False)
            self.ovpn_auth_box.set_visible(False)
            self._loaded_ovpn_path = None
            return
        ovpn_path_str, ask_auth = ovpn
        resolved = Path(ovpn_path_str).expanduser()
        self.ovpn_info_title.set_text(resolved.name)
        try:
            info = inspect_ovpn(resolved)
        except (ValueError, OSError) as error:
            self.ovpn_info_detail.set_text(str(error))
            self.ovpn_info_box.set_visible(True)
            self.ovpn_auth_box.set_visible(False)
            return

        self.ovpn_info_detail.set_text(summarize_openvpn_info(info))
        self.ovpn_info_box.set_visible(True)

        needs_panel = bool(info.needs_auth and not info.has_auth_file)
        self.ovpn_auth_box.set_visible(needs_panel)
        if not needs_panel:
            self._loaded_ovpn_path = None
            return

        self._syncing_ui = True
        try:
            effective_ask = bool(ask_auth or self._run_in_terminal)
            self.ovpn_ask_terminal.set_active(effective_ask)
            self.ovpn_creds_fields.set_visible(not effective_ask)

            saved_user, has_pw = load_openvpn_username(info.path)
            if self._loaded_ovpn_path != str(info.path):
                self._loaded_ovpn_path = str(info.path)
                self.ovpn_username.set_text(saved_user)
                self.ovpn_password.set_text("")
            if has_pw:
                self.ovpn_password.set_property("placeholder-text", "Saved privately (leave empty to keep)")
                self.ovpn_auth_status.set_text("Saved privately (chmod 600).")
                self.ovpn_clear_auth_btn.set_visible(True)
            else:
                self.ovpn_password.set_property("placeholder-text", "OpenVPN password")
                self.ovpn_auth_status.set_text("Stored privately with chmod 600; never placed in settings.json.")
                self.ovpn_clear_auth_btn.set_visible(False)
        finally:
            self._syncing_ui = False

    def _on_ovpn_ask_toggled(self, checkbox):
        if self._syncing_ui:
            return
        ovpn = extract_openvpn_command(self._command)
        if ovpn is None:
            return
        cfg_path = ovpn[0]
        ask_auth = checkbox.get_active()
        self.ovpn_creds_fields.set_visible(not ask_auth)
        new_cmd = openvpn_command(cfg_path, ask_auth=ask_auth)
        self._save_client(
            new_cmd,
            str(Path(cfg_path).expanduser().parent),
            name=f"OpenVPN · {Path(cfg_path).name}",
            icon="dialog-password-symbolic",
            terminal=ask_auth,
            category=CATEGORY_OPENVPN,
        )

    def _save_ovpn_credentials_clicked(self, *_):
        ovpn = extract_openvpn_command(self._command)
        if ovpn is None:
            return
        cfg_path = Path(ovpn[0]).expanduser().resolve()
        user = self.ovpn_username.get_text().strip()
        pw = self.ovpn_password.get_text()
        try:
            save_openvpn_auth(cfg_path, user, pw)
        except (ValueError, OSError) as error:
            self._set_status("error", "OpenVPN credentials", str(error))
            return
        self.ovpn_password.set_text("")
        self._sync_selection_ui()
        self.overlay.add_toast(Adw.Toast(title="OpenVPN credentials saved privately."))

    def _clear_ovpn_credentials_clicked(self, *_):
        ovpn = extract_openvpn_command(self._command)
        if ovpn is None:
            return
        clear_openvpn_auth(ovpn[0])
        self.ovpn_password.set_text("")
        self._sync_selection_ui()
        self.overlay.add_toast(Adw.Toast(title="Saved OpenVPN credentials removed."))

    def _prepare_openvpn_auth(self, config: Config):
        ovpn = extract_openvpn_command(config.command)
        if ovpn is None:
            return
        cfg_path = Path(ovpn[0]).expanduser().resolve()
        ask_auth = ovpn[1] or config.terminal
        try:
            info = inspect_ovpn(cfg_path)
        except (ValueError, OSError) as error:
            raise GatewayError(str(error)) from error
        if not info.needs_auth or info.has_auth_file or ask_auth:
            return

        user = self.ovpn_username.get_text().strip()
        pw = self.ovpn_password.get_text()
        if pw:
            try:
                save_openvpn_auth(cfg_path, user, pw)
            except (ValueError, OSError) as error:
                raise GatewayError(str(error)) from error
            self.ovpn_password.set_text("")
            self._sync_selection_ui()
            return

        saved_user, has_pw = load_openvpn_username(cfg_path)
        if has_pw:
            if user and user != saved_user:
                self.ovpn_password.grab_focus()
                raise GatewayError("Enter the OpenVPN password for the updated username.")
            return

        if not user:
            self.ovpn_username.grab_focus()
        else:
            self.ovpn_password.grab_focus()
        raise GatewayError(
            "Enter your OpenVPN username and password in the OpenVPN tab, or check 'Ask for credentials in a terminal window'."
        )

    def _apply_client(self, command, folder, *, name=None, icon=None, terminal=None, category=None, interface="auto"):
        use_terminal = self._run_in_terminal if terminal is None else bool(terminal)
        iface = (interface or "auto").strip() or "auto"
        try:
            Config(command, iface, 1089, folder, terminal=use_terminal).resolve_launch()
        except SandboxedPackageError as error:
            self.show_error_dialog("Choose a native VPN client", error)
            return False
        except (GatewayError, ValueError, OSError) as error:
            self._set_status("error", "Cannot use this launcher", str(error))
            return False
        self._save_client(
            command, folder, name=name, icon=icon, terminal=use_terminal, category=category, interface=iface,
        )
        return True

    def _apply_desktop(self, app, *, switch_category=True):
        try:
            validate_native((), desktop=app)
            raw = app.get_string("Exec") or ""
            args = desktop_exec_args(raw)
            directory = app.get_string("Path") or ""
            command = shlex.join(args)
            needs_terminal = bool(app.get_boolean("Terminal"))
            Config(command, "auto", 1089, directory, terminal=needs_terminal).resolve_launch()
        except SandboxedPackageError as error:
            self.show_error_dialog("Choose a native VPN client", error)
        except (GatewayError, ValueError, OSError) as error:
            self._set_status("error", "Cannot use this launcher", str(error))
        else:
            name = app.get_display_name() or ""
            icon = desktop_app_icon(app)
            category = infer_category(command)
            self._save_client(
                command, directory, name=name, icon=icon, terminal=needs_terminal, category=category,
            )
            if switch_category:
                self.set_category(category)

    def _choose_folder(self, parent, on_selected, initial=""):
        dialog = Gtk.FileChooserNative(
            title="Choose working folder", transient_for=parent,
            action=Gtk.FileChooserAction.SELECT_FOLDER, accept_label="Choose", cancel_label="Cancel",
        )
        candidate = Path(initial).expanduser() if initial else None
        if candidate and candidate.is_dir():
            dialog.set_current_folder(Gio.File.new_for_path(str(candidate)))

        def response(chooser, result):
            file = chooser.get_file() if result == Gtk.ResponseType.ACCEPT else None
            chooser.destroy()
            if file is not None and (path := file.get_path()):
                on_selected(path)

        dialog.connect("response", response)
        dialog.show()

    def _choose_file(self, title, filters, on_selected, *, initial_dir=""):
        dialog = Gtk.FileChooserNative(
            title=title, transient_for=self,
            action=Gtk.FileChooserAction.OPEN, accept_label="Choose", cancel_label="Cancel",
        )
        for label_text, patterns in filters:
            flt = Gtk.FileFilter()
            flt.set_name(label_text)
            for pattern in patterns:
                flt.add_pattern(pattern)
            dialog.add_filter(flt)
        candidate = Path(initial_dir).expanduser() if initial_dir else None
        if candidate and candidate.is_dir():
            dialog.set_current_folder(Gio.File.new_for_path(str(candidate)))

        def response(chooser, result):
            file = chooser.get_file() if result == Gtk.ResponseType.ACCEPT else None
            chooser.destroy()
            if file is not None and (filename := file.get_path()):
                on_selected(filename)

        dialog.connect("response", response)
        dialog.show()

    def _browse_executable(self, *_):
        self._open_executable_chooser(forced_category=None)

    def _browse_proxy_app(self, *_):
        self._open_executable_chooser(forced_category=CATEGORY_PROXY_APPS)

    def _open_executable_chooser(self, *, forced_category=None):
        def selected(filename):
            path = Path(filename)
            desktop_type = _desktop_app_type()
            if path.suffix == ".desktop" and (app := desktop_type.new_from_filename(filename)):
                self._apply_desktop(app, switch_category=(forced_category is None))
            else:
                cat = forced_category or self._category_for_command(shlex.quote(filename))
                term = False if cat == CATEGORY_PROXY_APPS else None
                if self._apply_client(shlex.quote(filename), str(path.parent), terminal=term, category=cat):
                    if forced_category is not None:
                        self.set_category(forced_category)

        self._choose_file("Choose VPN executable", (), selected, initial_dir=self._folder.strip())

    def _browse_wireguard(self, *_):
        wg_current = extract_wireguard_config_path(self._command)
        initial_dir = str(Path(wg_current).expanduser().parent) if wg_current else self._folder.strip()

        def selected(filename):
            try:
                profile = parse_wireguard_config(filename)
            except (ValueError, OSError) as error:
                self._set_status("error", "Invalid WireGuard config", str(error))
                return
            cmd = wireguard_command(profile.path)
            self._save_client(
                cmd,
                str(profile.path.parent),
                name=f"WireGuard · {profile.path.name}",
                icon="security-high-symbolic",
                terminal=False,
                category=CATEGORY_WIREGUARD,
            )
            self.set_category(CATEGORY_WIREGUARD)

        self._choose_file(
            "Choose WireGuard .conf profile",
            (("WireGuard configs (*.conf)", ("*.conf",)), ("All files", ("*",))),
            selected,
            initial_dir=initial_dir,
        )

    def _browse_ovpn(self, *_):
        ovpn_current = extract_openvpn_command(self._command)
        initial_dir = (
            str(Path(ovpn_current[0]).expanduser().parent)
            if ovpn_current else self._folder.strip()
        )

        def selected(filename):
            try:
                info = inspect_ovpn(filename)
            except (ValueError, OSError) as error:
                self._set_status("error", "Invalid OpenVPN config", str(error))
                return
            ask_auth = self.ovpn_ask_terminal.get_active() if info.needs_auth and not info.has_auth_file else False
            cmd = openvpn_command(info.path, ask_auth=ask_auth)
            self._save_client(
                cmd,
                str(info.path.parent),
                name=f"OpenVPN · {info.path.name}",
                icon="dialog-password-symbolic",
                terminal=ask_auth,
                category=CATEGORY_OPENVPN,
            )
            self.set_category(CATEGORY_OPENVPN)
            if info.needs_auth and not info.has_auth_file and not has_saved_openvpn_auth(info.path) and not ask_auth:
                self.ovpn_username.grab_focus()

        self._choose_file(
            "Choose OpenVPN .ovpn profile",
            (("OpenVPN profiles (*.ovpn, *.conf)", ("*.ovpn", "*.conf")), ("All files", ("*",))),
            selected,
            initial_dir=initial_dir,
        )

    def _custom_command_dialog(self, *_):
        known_auto = {s.command.strip() for group in self._shortcuts_by_category.values() for s in group}
        editing_special = next(
            (c for c in self._saved_clients
             if c.command.strip() == self._command
             and c.category == CATEGORY_SPECIAL
             and c.command.strip() not in known_auto),
            None,
        )
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Custom command",
            body="Enter a CLI or shell command (including optional leading cd /folder lines or &&) to save under Special.",
        )
        name_entry = Gtk.Entry(
            text=editing_special.name if editing_special else "",
            placeholder_text="Shortcut name (optional, e.g. My custom VPN)",
            hexpand=True,
        )
        buffer = Gtk.TextBuffer()
        buffer.set_text(editing_special.command if editing_special else "")
        command_view = Gtk.TextView(
            buffer=buffer, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR,
            left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False,
        )
        command_scroll = Gtk.ScrolledWindow(
            child=command_view, min_content_height=76, min_content_width=420,
            hscrollbar_policy=Gtk.PolicyType.NEVER,
        )
        command_scroll.add_css_class("dock-code")
        command_scroll.add_css_class("terminal-command-view")
        folder_entry = Gtk.Entry(
            text=editing_special.folder if editing_special else "",
            placeholder_text="Working folder (optional; extracted from cd if used)",
            hexpand=True,
        )
        browse_dir = action_button("Browse", "folder-open-symbolic")
        browse_dir.set_tooltip_text("Choose working folder")
        browse_dir.connect("clicked", lambda *_: self._choose_folder(dialog, folder_entry.set_text, folder_entry.get_text().strip()))
        iface_entry = Gtk.Entry(
            text=self._interface if editing_special else "auto",
            placeholder_text="auto",
            hexpand=True,
            max_length=15,
        )
        iface_entry.add_css_class("dock-code")
        terminal_check = Gtk.CheckButton(label="Run in terminal window")
        terminal_check.set_active(editing_special.terminal if editing_special else False)
        dialog.set_extra_child(stack(
            name_entry,
            command_scroll,
            row(folder_entry, browse_dir, spacing=8),
            row(label("VPN interface", "field-name"), iface_entry, spacing=8),
            terminal_check,
            spacing=8,
        ))
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("use", "Save &amp; select")
        dialog.set_default_response("use")

        def respond(_, response):
            if response != "use":
                return
            raw_command = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
            raw_folder = folder_entry.get_text().strip()
            custom_name = name_entry.get_text().strip()
            iface = iface_entry.get_text().strip() or "auto"
            try:
                cleaned_command, effective_folder = normalize_terminal_input(raw_command, raw_folder)
            except (GatewayError, ValueError, OSError) as error:
                self._set_status("error", "Cannot use this launcher", str(error))
                return
            if not cleaned_command:
                self._set_status("error", "Cannot use this launcher", "Enter a custom command first.")
                return
            if self._apply_client(
                cleaned_command,
                effective_folder,
                name=custom_name,
                icon="utilities-terminal-symbolic",
                terminal=terminal_check.get_active(),
                category=CATEGORY_SPECIAL,
                interface=iface,
            ):
                self.set_category(CATEGORY_SPECIAL)

        dialog.connect("response", respond)
        dialog.present()

    def _installed_apps(self, *_):
        dialog = Gtk.Window(title="Installed applications", transient_for=self, modal=True,
                            default_width=500, default_height=480)
        search = Gtk.SearchEntry(placeholder_text="Find an application")
        listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        listing.add_css_class("boxed-list")
        dialog.set_child(stack(search, Gtk.ScrolledWindow(child=listing, vexpand=True), spacing=8))
        desktop_type = _desktop_app_type()
        available = sorted((app for app in Gio.AppInfo.get_all()
                            if isinstance(app, desktop_type) and app.should_show()),
                           key=lambda app: app.get_display_name().casefold())

        def choose(_, app):
            dialog.close()
            self._apply_desktop(app, switch_category=True)

        def rebuild(*_):
            _clear_container(listing)
            query = search.get_text().casefold()
            for app in available:
                if query in app.get_display_name().casefold():
                    item = Adw.ActionRow(title=GLib.markup_escape_text(app.get_display_name()), activatable=True)
                    gicon = app.get_icon()
                    icon = (Gtk.Image.new_from_gicon(gicon) if gicon is not None
                            else Gtk.Image.new_from_icon_name("application-x-executable-symbolic"))
                    icon.set_pixel_size(24)
                    item.add_prefix(icon)
                    item.connect("activated", choose, app)
                    listing.append(item)

        search.connect("search-changed", rebuild)
        rebuild()
        dialog.present()

    def _activity_expanded(self, row_widget, _):
        if row_widget.get_expanded():
            self.activity.show_latest()

    def _set_status(self, state, title, detail):
        if self._state:
            self.state_panel.remove_css_class(self._state)
        self._state = state
        self.state_panel.add_css_class(state)
        self.status_title.set_text(title)
        self.status_detail.set_text(detail)
        busy = state in {"waiting", "stopping"}
        self.spinner.set_spinning(busy)
        self.spinner.set_visible(busy)

    def _toggle_gateway(self, *_):
        if self._stop is not None:
            self._request_stop()
            return
        try:
            find_sing_box()
            command = self._command
            if not command:
                raise GatewayError("Choose a VPN app, proxy app, or config file first.")
            config = Config(
                command=command, interface=self._interface.strip() or "auto",
                port=self.port.get_value_as_int(), directory=self._folder,
                upstream=self.upstream.get_text().strip(),
                terminal=self._run_in_terminal,
            )
            self._prepare_openvpn_auth(config)
            config.resolve_launch()
            Upstream.parse(config.upstream)
        except SandboxedPackageError as error:
            self.show_error_dialog("Choose a native VPN client", error)
            return
        except SingBoxMissingError as error:
            self.show_error_dialog("sing-box is required", error)
            return
        except (GatewayError, ValueError, OSError) as error:
            self._set_status("error", "Check settings", str(error))
            return
        self._record_saved_client(
            command, config.directory, terminal=config.terminal, category=self._category_for_command(command),
        )
        self._sync_selection_ui()
        self._persist_settings()
        self._ready_once = False
        waiting = ("Waiting for a VPN interface or a client-owned local proxy." if config.interface == "auto"
                   else f"Waiting for the VPN to bring up {config.interface}.")
        stop = threading.Event()
        self._stop = stop
        self._set_running(True)
        self._set_status("waiting", "Waiting", waiting)
        self.activity.append("VPN Dock", "Starting the VPN client in a private session.")

        def run():
            error = None
            try:
                with Gateway(config, output=self.activity.append) as gateway:
                    GLib.idle_add(self._attach_gateway, stop, gateway)
                    gateway.start(stop)
                    gateway.follow(stop)
            except Exception as exception:
                if not stop.is_set():
                    error = str(exception) or type(exception).__name__
                    self.activity.append("VPN Dock", error)
            GLib.idle_add(self._finished, stop, error)

        threading.Thread(target=run, name="vpn-dock-session", daemon=True).start()
        GLib.timeout_add(180, self._refresh_gateway, stop, waiting)

    def _attach_gateway(self, stop, gateway):
        if self._stop is stop:
            self._gateway = gateway
        return GLib.SOURCE_REMOVE

    def _refresh_gateway(self, stop, waiting):
        if self._stop is not stop:
            return GLib.SOURCE_REMOVE
        if stop.is_set():
            return GLib.SOURCE_CONTINUE
        ready = self._gateway is not None and self._gateway.ready.is_set()
        if ready and self._state != "ready":
            self._ready_once = True
            self._set_status(
                "ready", "Ready",
                "The selected forwarding path is ready. Check Internet access from the app using this proxy.",
            )
        elif not ready and self._state == "ready":
            self._set_status("waiting", "VPN disconnected", waiting)
        return GLib.SOURCE_CONTINUE

    def _set_running(self, running):
        self.config.set_sensitive(not running)
        content = self.start_button.get_child()
        self.start_button.set_sensitive(True)
        content.set_icon_name("media-playback-stop-symbolic" if running else "media-playback-start-symbolic")
        if running:
            content.set_label("Stop")
            self.start_button.remove_css_class("suggested-action")
        else:
            self.start_button.add_css_class("suggested-action")
            self._sync_start_label(self._command)

    def _request_stop(self):
        if self._stop is None or self._stop.is_set():
            return
        self._stop.set()
        self.start_button.set_sensitive(False)
        self._set_status("stopping", "Stopping", "Closing the VPN and its local proxy.")

    def _finished(self, stop, error):
        if self._stop is not stop:
            return GLib.SOURCE_REMOVE
        self._stop = None
        self._gateway = None
        if self._closing:
            self.destroy()
            return GLib.SOURCE_REMOVE
        self._set_running(False)
        if error and not stop.is_set():
            title = "VPN disconnected" if self._ready_once else "VPN session failed"
            self._set_status("error", title, error)
            self.activity_row.set_expanded(True)
        else:
            self._set_status("idle", "Stopped", "The VPN command and local proxy have stopped.")
        return GLib.SOURCE_REMOVE

    def _close_requested(self, *_):
        if self._stop is None:
            self._persist_settings()
            return False
        if self._closing or self._stop.is_set():
            self._closing = True
            return True
        if self._confirmation is not None:
            self._confirmation.present()
            return True
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Stop VPN Dock?",
            body="Closing the window ends the VPN session and its local proxy.",
        )
        dialog.add_response("cancel", "Keep running")
        dialog.add_response("stop", "Stop and close")
        dialog.set_response_appearance("stop", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def respond(_, response):
            self._confirmation = None
            if response == "stop":
                self.shutdown()

        self._confirmation = dialog
        dialog.connect("response", respond)
        dialog.present()
        return True

    def shutdown(self):
        self._persist_settings()
        if self._stop is None:
            self.destroy()
        else:
            self._closing = True


class Application(Adw.Application):
    def __init__(self):
        GLib.set_prgname(APP_ID)
        GLib.set_application_name("VPN Dock")
        super().__init__(application_id=APP_ID)
        self._fallback_icons = None

    def do_startup(self):
        Adw.Application.do_startup(self)
        display = Gdk.Display.get_default()
        provider = Gtk.CssProvider()
        provider.load_from_path(str(STYLE))
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        icons = Gtk.IconTheme.get_for_display(display)
        if not icons.has_icon(APP_ID):
            self._fallback_icons = TemporaryDirectory(prefix="vpndock-icon-")
            folder = Path(self._fallback_icons.name)
            (folder / f"{APP_ID}.png").symlink_to(ICON.resolve())
            icons.add_search_path(str(folder))
        Gtk.Window.set_default_icon_name(APP_ID)
        for watched_signal in (signal.SIGINT, signal.SIGTERM):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, watched_signal, self._shutdown)

    def do_shutdown(self):
        if self._fallback_icons is not None:
            self._fallback_icons.cleanup()
        Adw.Application.do_shutdown(self)

    def do_activate(self):
        window = self.get_active_window()
        if window is not None:
            window.present()
            return
        window = Window(self)
        window.present()
        try:
            find_sing_box()
        except SingBoxMissingError as error:
            window.show_error_dialog("sing-box is required", error)

    def _shutdown(self):
        for window in self.get_windows():
            if isinstance(window, Window):
                window.shutdown()
                break
        else:
            self.quit()
        return GLib.SOURCE_CONTINUE
