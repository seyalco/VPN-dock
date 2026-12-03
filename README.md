<div align="center">

# VPN Dock

**Run Linux VPN clients inside an isolated box and extract clean local `SOCKS5` & `HTTP` proxies — without touching your host routes.**

[![Linux](https://img.shields.io/badge/Platform-Linux%20x86__64-2ea44f?style=flat-square&logo=linux&logoColor=white)](https://github.com/seyalco/VPN-dock/releases)
[![Release](https://img.shields.io/github/v/release/seyalco/VPN-dock?style=flat-square&label=Latest%20Release)](https://github.com/seyalco/VPN-dock/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)

</div>

<p align="center">
  <img src="https://raw.githubusercontent.com/seyalco/VPN-dock/media/vpndock-main.png" alt="VPN Dock main window showing Ready state and saved VPN clients" width="660" />
</p>

VPN Dock isolates a VPN application (native GUI, CLI, or Flatpak local-proxy app) inside private Linux namespaces with its own NetworkManager, D-Bus, and firewall kill switch, then gives you a single local endpoint on `127.0.0.1` (default port `1089`) for browsers, terminals, or per-app routing with [Tundock](https://github.com/seyalco/TUN-dock).

---

## How it works

```mermaid
flowchart LR
    Client["VPN / Proxy Client<br/>(Proton VPN · WireGuard .conf ·<br/>OpenVPN .ovpn · Lantern · v2rayN · Carburetor)"] --> Box["Private VPN Dock Box<br/>(Isolated Net · Mount · NM · D-Bus)"]
    Upstream["Optional Upstream<br/>SOCKS5 Proxy"] -.->|"TCP / UDP + DoH DNS"| Box
    Box --> Exit["VPN TUN / WG<br/>or Client Local Proxy"]
    Exit --> KillSwitch["Fail-Closed nftables<br/>Kill Switch"]
    KillSwitch --> Bridge["Host Loopback Proxy<br/>socks5://127.0.0.1:1089<br/>http://127.0.0.1:1089"]
    Bridge --> Apps["Selected Browser / App /<br/>Tundock"]
```

---

## Download & Install

Grab the package for your system from the [**Releases page**](https://github.com/seyalco/VPN-dock/releases/latest) (all packages already bundle `sing-box` `1.14.4`):

| Distribution | File to download | Install & run |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Linux Mint** | `vpndock_1.0.1-1_amd64.deb` | `sudo apt install ./vpndock_1.0.1-1_amd64.deb` *(adds to app menu)* |
| **Fedora / RHEL / openSUSE** | `vpndock-1.0.1-1.x86_64.rpm` | `sudo dnf install ./vpndock-1.0.1-1.x86_64.rpm` *(adds to app menu)* |
| **Any Linux x86-64 (Portable)** | `VPN-Dock-1.0.1-linux-x86_64` | `chmod +x VPN-Dock-1.0.1-linux-x86_64 && ./VPN-Dock-1.0.1-linux-x86_64` |

---

## Quick Start

1. **Choose a VPN or proxy client from 5 categories**:
   - **VPN Apps** — Auto-detected native TUN desktop apps such as **Proton VPN**, **NordVPN**, **Mullvad**, **Windscribe**, and **IVPN**.
   - **WireGuard** — 1-click `.conf` file selector powered by VPN Dock's built-in `sing-box` WireGuard engine (no external `wireproxy` needed).
   - **OpenVPN** — 1-click `.ovpn` file selector with lightweight isolated execution, automatic DNS hook stubs, rootless DCO bypass (`--disable-dco`), `--mssfix 1280` over upstream SOCKS5, and optional privately saved credentials (`chmod 600` in `openvpn-auth/`) or interactive terminal prompt.
   - **Special** — Specialized circumvention clients such as **Lantern** (with persistent per-profile `machine-id` and cache so account logins stay signed in across launches), plus **Add custom command…** to save custom CLI or terminal VPN commands.
   - **Proxy Apps** — Local `SOCKS5` / `HTTP` proxy apps such as **v2rayN**, **Carburetor (Tor Flatpak)**, **Throne**, **Hiddify**, and **NekoBox** (add portable binaries via **Browse proxy app…**; portable folders automatically run with a safe copy-on-write overlay preserving host configs and auto-detect local SOCKS5/HTTP listeners).
2. **Optional upstream proxy** — Leave **Upstream SOCKS5** empty for direct internet access, or enter an existing proxy such as `socks5://127.0.0.3:2080` to chain your VPN through it.
3. **Start & connect** — Click a tile's or pill's play icon or click **Start**. For GUI clients, connect inside the opened window.
4. **Use the local proxy** — Once status shows **Ready**, point your browser, app, or [Tundock](https://github.com/seyalco/TUN-dock) to `socks5://127.0.0.1:1089` or `http://127.0.0.1:1089`. Both protocols share the same port (`IPv4 TCP`).

### Client Tips & Compatibility

- **Proton VPN (`protonvpn-app` & `.ovpn`)**: Fully supported via native `.rpm` / `.deb` or Proton `.ovpn` profiles with `/usr/bin/openvpn`. When chaining behind a TCP-only **Upstream SOCKS5** proxy, use **WireGuard TCP / Stealth** or **OpenVPN (TCP)** (e.g. `.tcp.ovpn`). UDP profiles (*WireGuard (UDP)* / *OpenVPN (UDP)*) also traverse Upstream SOCKS5 automatically when the upstream proxy supports **SOCKS5 UDP ASSOCIATE**; otherwise leave Upstream SOCKS5 empty for direct mode.
- **CLI & Terminal Clients (`wireproxy`, `openvpn`, `konsole`, `kitty`)**: Paste `cd /dir && ./wireproxy --config "/path/profile.conf"` (even across multiple lines) into **Special → Add custom command…**. VPN Dock extracts `cd` into Working folder, mounts referenced config files read-only inside the sandbox, detects dual-stack loopback listeners, provides benign no-op `/etc/openvpn/update-resolv-conf` / `update-systemd-resolved` hooks, recognizes both `tun` and kernel `ovpn` DCO interfaces, and supports **Run in terminal window** as well as `Terminal=true` `.desktop` entries (or `--auth-user-pass /path/to/auth.txt` for unattended OpenVPN sign-in).
- **Portable Proxy Apps (`v2rayN`, `Throne`, `Hiddify`)**: Supports both Wayland and X11/XWayland GUI clients inside the private namespace (staging a scoped `.Xauthority` for the isolated `vpndock` hostname, enabling X11 MIT-SHM and unprivileged `/dev/dri/renderD*` GPU render nodes for lag-free rendering). Portable app folders use an in-memory `--tmp-overlay` so `xray` / `sing-box` / `ThroneCore` run cleanly without modifying host files or databases.
- **Lantern & NordVPN**: Supported via native `.rpm` / `.deb` packages.
- **Flatpak apps (such as Carburetor / Tor)**: Flatpak apps that expose a local `SOCKS5` or `HTTP CONNECT` proxy run cleanly inside VPN Dock's private network when **VPN interface** is `auto`. Flatpak apps cannot create `TUN`/`WireGuard` interfaces because Flatpak's sandbox strips `CAP_NET_ADMIN` — use a native package for TUN-based VPNs.
- **Unsupported**: Snap packages, portal launchers (`flatpak-spawn`), container wrappers (`distrobox`), and browser extensions.

<details>
<summary><strong>Screenshot: Built-in Help & Compatibility guide</strong></summary>

<p align="center">
  <img src="https://raw.githubusercontent.com/seyalco/VPN-dock/media/vpndock-help.png" alt="VPN Dock built-in Help dialog" width="540" />
</p>

</details>

---

## Technical Details & Developing

<details>
<summary><strong>Profiles, Keyring & Desktop Integration</strong></summary>

- **Portable menu shortcut**: From a source checkout, run `./packaging/register-desktop.sh /absolute/path/to/VPN-Dock` to add the portable executable and its icon to your application menu. Keep the binary at a stable path.
- **Isolated keyring (`gnome-keyring`)**: When installed, VPN Dock initializes and unlocks a separate Secret Service store per executable under `${XDG_CONFIG_HOME:-$HOME/.config}/vpndock/keyrings`.
- **Client profiles & settings**: Each client keeps isolated user/daemon state, cache, and a persistent private `machine-id` in `${XDG_CONFIG_HOME:-$HOME/.config}/vpndock/profiles`. UI preferences and saved client shortcuts (without passwords or proxy credentials) live in `${XDG_CONFIG_HOME:-$HOME/.config}/vpndock/settings.json`, while optional saved OpenVPN logins live with mode `0600` inside `${XDG_CONFIG_HOME:-$HOME/.config}/vpndock/openvpn-auth/`.

</details>

<details>
<summary><strong>Network Isolation & Kill Switch Architecture</strong></summary>

- **Direct uplink & zero-fork cross-namespace bridge**: Uses `pasta` user-space networking (`vpngate0`) in the private namespace, and bridges the single host loopback endpoint (`127.0.0.1`) into the private proxy engine via an `asyncio` `bridge_worker` passing the listening descriptor (no per-connection `socat` fork overhead or socket stalls).
- **SOCKS5 upstream mode**: Host-side `sing-box` joins the private user namespace (`--userns` with `CAP_SYS_ADMIN` / `CAP_NET_ADMIN`) to create `vpd-ingress` inside the private network namespace after probing the upstream SOCKS5 proxy for `UDP ASSOCIATE` support — relaying TCP, DoH DNS, and UDP (when supported, otherwise automatically falling back to TCP + DNS).
- **Native VPN vs. Flatpak local-proxy**: Native VPN clients run in private user/mount/PID namespaces with staged private NetworkManager, D-Bus, benign OpenVPN DNS hook stubs, and read-only mounts for referenced CLI config arguments. Standard `flatpak run` entries run nested inside the private network namespace with `--share=network` and `PR_SET_CHILD_SUBREAPER` so their local `SOCKS5` / `HTTP CONNECT` listeners are detected reliably while keeping the host network isolated.
- **Fail-closed `nftables` kill switch (`vpndock_egress`)**: The outbound proxy runs under a delegated subordinate Linux UID (`PROXY_ID = 1`). Private `nftables` permits IPv4 TCP traffic *only* through the verified VPN interface or exact client-owned loopback proxy, plus replies to the local bridge. Any disconnect immediately drops traffic instead of falling back to the base host network.
- **Trust model**: The selected client's own network operations happen inside the private namespaces, but native/Flatpak clients should still be trusted executables.

</details>

<details>
<summary><strong>Host Dependencies, Source Runs & Tests</strong></summary>

Linux requires unprivileged user namespaces and configured subordinate UID/GID ranges (`getsubids`). On Fedora / Ubuntu, system packages provide:

- Python 3.10+, PyGObject, GTK 4, libadwaita, GdkPixbuf
- `NetworkManager`, `dbus-daemon`, `bubblewrap`, `util-linux`, `iproute`/`iproute2`, `nftables`, `passt`/`pasta`, `shadow-utils-subid`/`uidmap`, `/dev/net/tun`
- Optional: `gnome-keyring`, `dconf`

For running directly from source (`./run-vpndock`), install `sing-box` 1.14+ via [upstream packages](https://sing-box.sagernet.org/installation/package-manager/) or [official releases](https://github.com/SagerNet/sing-box/releases) to `~/.local/bin/sing-box`. Engine search order:

1. `VPNDOCK_SING_BOX` environment variable
2. `bin/sing-box` or `sing-box` next to the launcher / checkout
3. `${XDG_DATA_HOME:-$HOME/.local/share}/vpndock/bin/sing-box`, then `~/.local/bin/sing-box`
4. `sing-box` on `$PATH`

Check runtime readiness, run unit/integration tests, and build packages locally:

```sh
./run-vpndock --check-runtime
/usr/bin/python3 -m unittest discover -s tests -p 'test_*.py' -v
VPNDOCK_SING_BOX=/path/to/sing-box /usr/bin/python3 tests/integration.py

# Build single-file portable + .deb + .rpm
./packaging/make-portable.sh --engine /path/to/sing-box --engine-license /path/to/LICENSE \
  --engine-source https://github.com/SagerNet/sing-box/tree/v1.14.4 /tmp/VPN-Dock-1.0.1-linux-x86_64
/usr/bin/python3 packaging/make-packages.py --engine /path/to/sing-box --engine-license /path/to/LICENSE \
  --engine-source https://github.com/SagerNet/sing-box/tree/v1.14.4 --output-dir /tmp
```

</details>

---

## راهنمای سریع

۱. بستهٔ `.rpm` (فدورا)، `.deb` (اوبونتو/دبیان) یا نسخهٔ قابل‌حمل را از [صفحهٔ Release](https://github.com/seyalco/VPN-dock/releases/latest) نصب یا اجرا کنید.
۲. از بین ۵ دسته‌بندی آماده در برنامه، گزینهٔ خود را با یک کلیک انتخاب کنید:
   - **VPN Apps**: فیلترشکن‌های عمومی TUN (مثل **Proton VPN** و **NordVPN**)
   - **WireGuard**: انتخاب مستقیم فایل `.conf` وایرگارد (اجرا با موتور داخلی `sing-box` بدون نیاز به فایل خارجی `wireproxy`)
   - **OpenVPN**: انتخاب مستقیم فایل `.ovpn` همراه با ذخیرهٔ امن نام کاربری/رمز یا ورود تعاملی در ترمینال
   - **Special**: نرم‌افزارهای خاص مثل **Lantern** (با حفظ نشست و لاگین در اجراهای بعدی) و بخش **Add custom command…** برای ذخیرهٔ دستورات اختصاصی یا ترمینالی
   - **Proxy Apps**: نرم‌افزارهای پروکسی‌محور مثل **v2rayN**، **Carburetor (Tor)** و **Throne**
۳. در صورت نیاز آدرس پروکسی بالادست را در **Upstream SOCKS5** وارد کنید (مثلاً `socks5://127.0.0.3:2080`) وگرنه خالی بگذارید؛ در صورت پشتیبانی پروکسی از **UDP ASSOCIATE**، پروتکل‌های UDP (مثل WireGuard) هم خودکار عبور می‌کنند و برای پروکسی‌های TCP-only می‌توانید از **OpenVPN TCP** (`.tcp.ovpn`) یا گزینه‌های **Use Proton VPN protocols** استفاده کنید.
۴. **Start** را بزنید و پس از **Ready** شدن، آدرس `socks5://127.0.0.1:1089` یا `http://127.0.0.1:1089` را در مرورگر یا **Tundock** استفاده کنید.

---

## License

VPN Dock is licensed under [GPL-3.0-or-later](LICENSE). Portable and binary packages bundle `sing-box` by SagerNet under GPL-3.0-or-later with upstream additional terms — run with `--portable-notices` to view full license notices and matching engine source links. · [Third-party notices](THIRD-PARTY-NOTICES) · [Releases](https://github.com/seyalco/VPN-dock/releases)
