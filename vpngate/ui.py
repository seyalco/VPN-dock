"""Native GTK interface for the private VPN gateway."""

from collections import deque
from pathlib import Path
import shlex
import signal
from tempfile import TemporaryDirectory
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Adw, Gdk, GdkPixbuf, Gio, GLib, GObject, Gtk

from . import __version__
from .core import (
    Config, Gateway, GatewayError, SingBoxMissingError,
    command_head_tokens, find_sing_box, normalize_terminal_input,
)
from .ingress import Upstream
from .settings import (
    SavedClient, Settings, load_settings, remove_saved_client,
    sanitize_upstream, save_settings, upsert_saved_client,
)
from .validation import SandboxedPackageError, flatpak_target, validate_native

APP_ID = "io.github.vpndock.VpnDock"
STYLE = Path(__file__).with_name("style.css")
ICON = Path(__file__).with_name("vpndock.png")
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
        "How to use it",
        (
            ("1. Choose a VPN client",
             "Pick an app from Installed apps, Browse, or Terminal command…. Recent clients remain pinned as quick-select pills."),
            ("2. Upstream SOCKS5 (optional)",
             "Leave empty for direct internet access, or enter another SOCKS5 proxy (such as socks5://127.0.0.3:2080) to chain your VPN through it."),
            ("3. Start and connect",
             "Click Start, then sign in and connect inside the VPN window that opens. Keep VPN interface set to auto for automatic detection."),
            ("4. Point your apps to VPN Dock",
             "When status becomes Ready, copy the socks5:// or http:// address into your target app or browser. Click Stop to end the VPN and proxy."),
        ),
    ),
    (
        "Supported clients & protocols",
        (
            ("Compatible native clients",
             "Native Linux .rpm / .deb or standalone Wayland and CLI clients that create a TUN/WireGuard interface, use NetworkManager, or open a local proxy — including Proton VPN, Lantern, NordVPN, OpenVPN, wireproxy, sing-box, and WireGuard."),
            ("CLI commands & terminal mode",
             "Paste shell commands such as cd /path/to/app && ./wireproxy --config profile.conf or openvpn --config profile.ovpn directly into Terminal command… (single-line or multi-line). VPN Dock supplies no-op /etc/openvpn/update-resolv-conf hooks automatically; turn on Run in terminal window for interactive password prompts or use --auth-user-pass auth.txt."),
            ("Proton VPN & WireGuard over an upstream SOCKS5 proxy",
             "In Proton VPN Settings → Connection, enable \"Use Proton VPN protocols\" (Smart, WireGuard TCP, or Stealth) or choose OpenVPN (TCP). WireGuard (wireproxy) and OpenVPN (UDP) automatically use the upstream SOCKS5 proxy when it supports UDP ASSOCIATE; OpenVPN (TCP) (such as Proton .tcp.ovpn) and WireGuard TCP work even over TCP-only SOCKS5 proxies."),
            ("Flatpak local-proxy apps",
             "Standard Flatpak apps that expose a local SOCKS5 or HTTP proxy (such as Carburetor / Tor) work when VPN interface is set to auto. Flatpak apps cannot create TUN/WireGuard interfaces or use NetworkManager because Flatpak's sandbox removes those privileges."),
            ("Unsupported packages",
             "Snap packages, portal wrappers (flatpak-spawn), browser extensions, and X11-only GUI apps are blocked because they cannot safely run inside VPN Dock's isolated namespace."),
        ),
    ),
    (
        "CLI & terminal VPN guides",
        (
            ("wireproxy (WireGuard configs)",
             "Open Terminal command… and paste either two lines (cd /path/to/WireProxy and ./wireproxy --config \"/path/to/profile.conf\") or a single line (cd /path/to/WireProxy && ./wireproxy --config \"/path/to/profile.conf\"). VPN Dock extracts the cd directory into Working folder, mounts referenced config files read-only inside the sandbox, and detects wireproxy's local SOCKS5 listener automatically with VPN interface set to auto."),
            ("OpenVPN interactive sign-in (.ovpn)",
             "Run openvpn --config \"/path/to/profile.ovpn\" with Run in terminal window checked so a private terminal opens inside the sandbox for interactive username/password prompts (such as Proton .tcp.ovpn profiles)."),
            ("OpenVPN automatic sign-in (--auth-user-pass)",
             "For unattended startup (with Run in terminal window unchecked), save a 2-line file (line 1: username, line 2: password; lock it with chmod 600 auth.txt) and run openvpn --config \"/path/to/profile.ovpn\" --auth-user-pass \"/path/to/auth.txt\". VPN Dock supplies no-op /etc/openvpn/update-resolv-conf and update-systemd-resolved hooks automatically, disables incompatible kernel DCO (--disable-dco) inside the rootless namespace, and recognizes both tun and kernel ovpn DCO interfaces."),
            ("Upstream SOCKS5: TCP vs UDP (WireGuard & OpenVPN)",
             "Standard WireGuard servers only speak UDP (not raw TCP on a UDP-only endpoint). When an Upstream SOCKS5 address is set, VPN Dock probes SOCKS5 UDP ASSOCIATE automatically: if supported, wireproxy (WireGuard UDP) and OpenVPN (UDP) traverse Upstream SOCKS5 directly. If your upstream proxy is TCP-only (Activity log shows TCP-only, e.g. Tor or ssh -D), use OpenVPN TCP (.tcp.ovpn), Proton WireGuard TCP / Stealth, or leave Upstream SOCKS5 empty for direct mode."),
            ("Interactive terminal shell (konsole, kitty, etc.)",
             "If you launch a terminal emulator directly as your VPN client, use the Folder button to set Working folder to the directory holding your VPN binaries and configs so it is mounted read-only inside the isolated home."),
        ),
    ),
    (
        "Profiles & troubleshooting",
        (
            ("Saved profiles",
             "Each VPN client keeps its own isolated profile and keyring under ~/.config/vpndock/, so logins and setup persist across launches without touching host configs."),
            ("Remembered settings",
             "Your last client, local port, saved shortcuts, and sanitized upstream address (without credentials) are stored in ~/.config/vpndock/settings.json."),
            ("Activity log",
             "Expand Activity log at the bottom of the main window to inspect live VPN, NetworkManager, and proxy messages if a connection fails."),
        ),
    ),
)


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
        message = f"[{source}] {line.rstrip()}".replace("\r", " ").replace("\n", " ").replace("\0", "�")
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


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="VPN Dock", default_width=820, default_height=760)
        self.set_size_request(590, 505)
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
        self._desktop_icons = None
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

        self.command = Gtk.Entry(placeholder_text="Executable path with arguments", hexpand=True)
        self.command.add_css_class("dock-code")
        self.command.set_text(self._saved.command)
        self.command.connect("activate", self._toggle_gateway)
        self.browse = action_button("Browse", "document-open-symbolic")
        self.browse.connect("clicked", self._browse_executable)
        self.installed = action_button("Installed apps", "view-grid-symbolic")
        self.installed.connect("clicked", self._installed_apps)
        self.terminal = action_button("Terminal command…", "utilities-terminal-symbolic")
        self.terminal.connect("clicked", self._terminal_command)
        self.saved_box = Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE, row_spacing=6, column_spacing=6, homogeneous=False,
        )
        self.folder = Gtk.Entry(placeholder_text="Working folder (defaults to home)", hexpand=True)
        self.folder.set_text(self._saved.folder)
        self.browse_folder = action_button("Folder", "folder-open-symbolic")
        self.browse_folder.set_tooltip_text("Choose working folder")
        self.browse_folder.connect("clicked", self._browse_folder)
        self.run_in_terminal = Gtk.CheckButton(label="Run in terminal window")
        self.run_in_terminal.set_active(self._saved.terminal)
        self.run_in_terminal.set_tooltip_text(
            "Open a terminal window inside the private network for interactive CLI VPNs"
        )
        self.interface = Gtk.Entry(text=self._saved.interface, hexpand=True, max_length=15)
        self.interface.add_css_class("dock-code")
        self.port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.port.set_value(self._saved.port)
        self.port.set_numeric(True)
        self.port.set_hexpand(True)
        interface_field = stack(label("VPN interface (optional)", "field-name"), self.interface, spacing=6)
        port_field = stack(label("Local port", "field-name"), self.port, spacing=6)
        self.upstream = Gtk.Entry(placeholder_text="socks5://127.0.0.1:8083", hexpand=True)
        self.upstream.add_css_class("dock-code")
        self.upstream.set_text(self._saved.upstream)
        upstream_field = stack(
            label("Upstream SOCKS5 (optional)", "field-name"),
            self.upstream, label("Leave empty for direct access. A SOCKS5 uplink carries TCP, DNS, and UDP when supported.",
                                 "dock-muted", wrap=True), spacing=6,
        )
        client_title = label("VPN client", "section-title")
        client_title.set_hexpand(True)
        compatibility = action_button("Compatibility", "help-browser-symbolic")
        compatibility.connect("clicked", self._compatibility)
        config = stack(
            row(client_title, compatibility, spacing=8), self.command,
            row(self.installed, self.browse, self.terminal, spacing=8), self.saved_box,
            row(self.folder, self.browse_folder, spacing=8), self.run_in_terminal,
            row(interface_field, port_field, spacing=12), upstream_field, spacing=10,
        )
        self.config = config
        config.add_css_class("dock-card")

        self.endpoints = {}
        endpoint_rows = [
            self._endpoint_row("SOCKS5", "socks5"),
            self._endpoint_row("HTTP CONNECT", "http"),
        ]
        endpoints = stack(label("Local proxy addresses", "section-title"), *endpoint_rows, spacing=8)
        endpoints.add_css_class("dock-card")
        self.port.connect("value-changed", self._update_addresses)
        self._update_addresses()
        self._rebuild_saved_clients()

        self.activity = Activity()
        self.activity_row = Adw.ExpanderRow(title="Activity log", subtitle="VPN and proxy messages")
        self.activity_row.add_row(self.activity.scroll)
        self.activity_row.connect("notify::expanded", self._activity_expanded)
        activity_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        activity_list.add_css_class("boxed-list")
        activity_list.add_css_class("activity-list")
        activity_list.append(self.activity_row)

        content = stack(intro, self.state_panel, config, endpoints, activity_list, spacing=12)
        content.add_css_class("dock-content")
        clamp = Adw.Clamp(maximum_size=800, tightening_threshold=740, child=content)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True, child=clamp)

        self.start_button = action_button("Start", "media-playback-start-symbolic")
        self.start_button.add_css_class("dock-start")
        self.start_button.add_css_class("suggested-action")
        self.start_button.connect("clicked", self._toggle_gateway)
        footer = row(Gtk.Box(hexpand=True), self.start_button)
        footer.add_css_class("dock-footer")
        self.overlay.set_child(stack(header, scroll, footer))
        initial_detail = ("VPN client selected. Start when ready."
                          if self._saved.command else "Choose a VPN executable to start.")
        self._set_status("idle", "Idle", initial_detail)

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
            default_width=600, default_height=660,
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
            for app in Gio.AppInfo.get_all():
                if not isinstance(app, Gio.DesktopAppInfo):
                    continue
                raw = app.get_string("Exec") or ""
                try:
                    parts = shlex.split(raw)
                except ValueError:
                    continue
                if not parts:
                    continue
                icon = app.get_string("Icon") or ""
                if not icon and (gicon := app.get_icon()) is not None:
                    icon = gicon.to_string() or ""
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
        tokens = command_head_tokens(command)
        if not tokens:
            return "", ""
        try:
            flatpak = flatpak_target(tokens)
        except ValueError:
            flatpak = None
        key = flatpak[1] if flatpak is not None else Path(tokens[0]).name
        return self._desktop_catalog().get(key, ("", ""))

    def _rebuild_saved_clients(self):
        while child := self.saved_box.get_first_child():
            self.saved_box.remove(child)
        self.saved_box.set_visible(bool(self._saved_clients))
        active = self.command.get_text().strip()
        for item in self._saved_clients:
            pill = Gtk.Box(spacing=2)
            pill.add_css_class("saved-vpn-pill")
            if item.command.strip() == active:
                pill.add_css_class("active")
            select = Gtk.Button(has_frame=False)
            select.add_css_class("saved-vpn-select")
            select.set_tooltip_text(item.command)
            select.set_child(row(client_icon_widget(item.icon, 18), label(item.name), spacing=6))
            select.connect("clicked", self._select_saved_client, item)
            remove = Gtk.Button.new_from_icon_name("window-close-symbolic")
            remove.set_has_frame(False)
            remove.add_css_class("saved-vpn-remove")
            remove.set_tooltip_text(f"Remove {item.name}")
            remove.connect("clicked", self._remove_saved_client, item.command)
            pill.append(select)
            pill.append(remove)
            self.saved_box.append(pill)

    def _select_saved_client(self, _, item):
        self._save_client(
            item.command, item.folder, name=item.name, icon=item.icon, terminal=item.terminal,
        )

    def _remove_saved_client(self, _, command):
        self._saved_clients = remove_saved_client(self._saved_clients, command)
        self._rebuild_saved_clients()
        self._persist_settings()

    def _record_saved_client(self, command, folder, *, name=None, icon=None, terminal=None):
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
        entry_terminal = self.run_in_terminal.get_active() if terminal is None else bool(terminal)
        self._saved_clients = upsert_saved_client(
            self._saved_clients,
            SavedClient(
                name=entry_name, command=cleaned, folder=folder,
                icon=entry_icon, terminal=entry_terminal,
            ),
            terminal=entry_terminal,
        )
        self._rebuild_saved_clients()

    def _persist_settings(self):
        raw_upstream = self.upstream.get_text().strip()
        sanitized_upstream = sanitize_upstream(raw_upstream)
        upstream = self._saved.upstream if sanitized_upstream is None else sanitized_upstream
        updated = Settings(
            command=self.command.get_text().strip(),
            folder=self.folder.get_text(),
            interface=self.interface.get_text().strip() or "auto",
            port=self.port.get_value_as_int(),
            upstream=upstream,
            saved_clients=self._saved_clients,
            terminal=self.run_in_terminal.get_active(),
        )
        if updated != self._saved:
            try:
                save_settings(updated)
            except (OSError, ValueError):
                pass
            else:
                self._saved = updated

    def _save_client(self, command, folder, *, name=None, icon=None, terminal=None):
        self.command.set_text(command)
        self.folder.set_text(folder)
        tokens = command_head_tokens(command)
        try:
            is_flatpak = flatpak_target(tokens) is not None
        except ValueError:
            is_flatpak = False
        if is_flatpak:
            if self.interface.get_text().strip() != "auto":
                self.interface.set_text("auto")
            self.run_in_terminal.set_active(False)
            effective_terminal = False
        else:
            if terminal is not None:
                self.run_in_terminal.set_active(bool(terminal))
            effective_terminal = self.run_in_terminal.get_active()
        self._record_saved_client(
            command, folder, name=name, icon=icon, terminal=effective_terminal,
        )
        self._persist_settings()
        if self._state == "error":
            self._set_status("idle", "Idle", "VPN client selected. Start when ready.")

    def _apply_client(self, command, folder, *, terminal=None):
        use_terminal = self.run_in_terminal.get_active() if terminal is None else bool(terminal)
        try:
            Config(command, "auto", 1089, folder, terminal=use_terminal).resolve_launch()
        except SandboxedPackageError as error:
            self.show_error_dialog("Choose a native VPN client", error)
        except (GatewayError, ValueError, OSError) as error:
            self._set_status("error", "Cannot use this launcher", str(error))
        else:
            self._save_client(command, folder, terminal=use_terminal)

    def _apply_desktop(self, app):
        try:
            validate_native((), desktop=app)
            raw = app.get_string("Exec") or ""
            args = [arg.replace("%%", "%") for arg in shlex.split(raw)
                    if not arg.startswith("%") and arg not in ("@@", "@@u")]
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
            icon = app.get_string("Icon") or ""
            if not icon and (gicon := app.get_icon()) is not None:
                icon = gicon.to_string() or ""
            self._save_client(command, directory, name=name, icon=icon, terminal=needs_terminal)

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

    def _browse_folder(self, *_):
        self._choose_folder(self, self.folder.set_text, self.folder.get_text().strip())

    def _browse_executable(self, *_):
        dialog = Gtk.FileChooserNative(
            title="Choose VPN executable", transient_for=self,
            action=Gtk.FileChooserAction.OPEN, accept_label="Choose", cancel_label="Cancel",
        )

        def response(chooser, result):
            file = chooser.get_file() if result == Gtk.ResponseType.ACCEPT else None
            chooser.destroy()
            if file is None or not (filename := file.get_path()):
                return
            path = Path(filename)
            if path.suffix == ".desktop" and (app := Gio.DesktopAppInfo.new_from_filename(filename)):
                self._apply_desktop(app)
            else:
                self._apply_client(shlex.quote(filename), str(path.parent))

        dialog.connect("response", response)
        dialog.show()

    def _terminal_command(self, *_):
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Terminal command",
            body="Enter or paste a command (including optional leading cd /folder lines or &&), and choose its working folder.",
        )
        buffer = Gtk.TextBuffer()
        buffer.set_text(self.command.get_text())
        command_view = Gtk.TextView(
            buffer=buffer, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR,
            left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False,
        )
        command_scroll = Gtk.ScrolledWindow(
            child=command_view, min_content_height=72, min_content_width=420,
            hscrollbar_policy=Gtk.PolicyType.NEVER,
        )
        command_scroll.add_css_class("dock-code")
        command_scroll.add_css_class("terminal-command-view")
        folder = Gtk.Entry(
            text=self.folder.get_text(),
            placeholder_text="Working folder (optional; extracted from cd if used)",
            hexpand=True,
        )
        browse_dir = action_button("Browse", "folder-open-symbolic")
        browse_dir.set_tooltip_text("Choose working folder")
        browse_dir.connect("clicked", lambda *_: self._choose_folder(dialog, folder.set_text, folder.get_text().strip()))
        terminal_check = Gtk.CheckButton(label="Run in terminal window")
        terminal_check.set_active(self.run_in_terminal.get_active())
        dialog.set_extra_child(stack(command_scroll, row(folder, browse_dir, spacing=8), terminal_check, spacing=8))
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("use", "Use command")
        dialog.set_default_response("use")

        def respond(_, response):
            if response != "use":
                return
            raw_command = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
            raw_folder = folder.get_text().strip()
            try:
                cleaned_command, effective_folder = normalize_terminal_input(raw_command, raw_folder)
            except (GatewayError, ValueError, OSError) as error:
                self._set_status("error", "Cannot use this launcher", str(error))
                return
            self._apply_client(cleaned_command, effective_folder, terminal=terminal_check.get_active())

        dialog.connect("response", respond)
        dialog.present()

    def _installed_apps(self, *_):
        dialog = Gtk.Window(title="Installed applications", transient_for=self, modal=True,
                            default_width=500, default_height=480)
        search = Gtk.SearchEntry(placeholder_text="Find an application")
        listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        listing.add_css_class("boxed-list")
        dialog.set_child(stack(search, Gtk.ScrolledWindow(child=listing, vexpand=True), spacing=8))
        available = sorted((app for app in Gio.AppInfo.get_all()
                            if isinstance(app, Gio.DesktopAppInfo) and app.should_show()),
                           key=lambda app: app.get_display_name().casefold())

        def choose(_, app):
            dialog.close()
            self._apply_desktop(app)

        def rebuild(*_):
            while child := listing.get_first_child():
                listing.remove(child)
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
            command = self.command.get_text().strip()
            if not command:
                self.command.grab_focus()
                raise GatewayError("Choose the VPN executable or enter its command.")
            config = Config(
                command=command, interface=self.interface.get_text().strip() or "auto",
                port=self.port.get_value_as_int(), directory=self.folder.get_text(),
                upstream=self.upstream.get_text().strip(),
                terminal=self.run_in_terminal.get_active(),
            )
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
        self._record_saved_client(command, config.directory, terminal=config.terminal)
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
        content.set_label("Stop" if running else "Start")
        content.set_icon_name("media-playback-stop-symbolic" if running else "media-playback-start-symbolic")
        if running:
            self.start_button.remove_css_class("suggested-action")
        else:
            self.start_button.add_css_class("suggested-action")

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
            self._request_stop()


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
