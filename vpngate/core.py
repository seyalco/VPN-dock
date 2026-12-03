"""Supervise a private VPN namespace and its host-loopback proxy."""

from contextlib import ExitStack
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import shlex
import shutil
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .desktop import NM_BRIDGE, NM_INTERNAL_INTERFACES, NM_VETH_PEER, NM_VETH_PORT, RUNTIME, SYSTEM_PATH
from .ingress import RELAY_PORT, UPLINK_INTERFACE as CHAIN_UPLINK, Upstream, start_chained
from .local_proxy import LocalProxy
from .openvpn_config import (
    extract_openvpn_command,
    has_saved_openvpn_auth,
    inspect_ovpn,
    openvpn_auth_dir,
    openvpn_auth_path,
)
from .wireguard import (
    WG_PROXY_PORT,
    build_singbox_wireguard_config,
    extract_wireguard_config_path,
    parse_wireguard_config,
    summarize_wireguard_profile,
)

ROOT = Path(__file__).resolve().parent
UPLINK = "vpngate0"
MIXED_PORT = 39821
RESOLVER = "1.1.1.1"
PROXY_ID = 1


_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)
_FORBIDDEN_LAUNCHERS = frozenset({"sudo", "pkexec", "systemctl", "xdg-open", "cd"})


class GatewayError(RuntimeError):
    pass


class SingBoxMissingError(GatewayError):
    pass


@dataclass(frozen=True)
class LaunchSpec:
    argv: list[str]
    executable: str
    directory: Path | None = None
    builtin: str = ""
    config_file: Path | None = None
    auth_file: Path | None = None


def _scan_raw_clauses(raw: str):
    """Split a shell command string into (text, operator, next_offset) clauses."""
    clauses = []
    start = 0
    index = 0
    length = len(raw)
    quote = None
    while index < length:
        char = raw[index]
        if quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if quote == '"':
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quote = None
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "#" and (index == 0 or raw[index - 1] in " \t\r\n;&|"):
            while index < length and raw[index] != "\n":
                index += 1
            continue
        if raw[index:index + 2] in {"&&", "||"}:
            op = raw[index:index + 2]
            clauses.append((raw[start:index], op, index + 2))
            index += 2
            start = index
            continue
        if char in {";", "\n", "|"}:
            clauses.append((raw[start:index], char, index + 1))
            index += 1
            start = index
            continue
        if char == "&" and not (index > 0 and raw[index - 1] in "<>"):
            clauses.append((raw[start:index], char, index + 1))
            index += 1
            start = index
            continue
        index += 1
    if start <= length:
        clauses.append((raw[start:], "", length))
    return clauses


def split_shell_command(raw: str):
    """Tokenize a shell-like command into non-empty (tokens, operator, raw_text, next_offset) clauses."""
    lexer = shlex.shlex(raw, posix=True, punctuation_chars=";&|\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    try:
        list(lexer)
    except ValueError as error:
        raise GatewayError("Check the quoting in the VPN command.") from error

    statements = []
    for clause_text, op, next_offset in _scan_raw_clauses(raw):
        try:
            tokens = shlex.split(clause_text)
        except ValueError as error:
            raise GatewayError("Check the quoting in the VPN command.") from error
        if tokens:
            statements.append((tokens, op, clause_text.strip(), next_offset))
        elif op in {"|", "||", "&"}:
            raise GatewayError("Check the operators in the VPN command.")
    return statements


def _parse_cd_target(tokens):
    if not tokens or tokens[0] != "cd":
        return None
    if len(tokens) == 1:
        return "~"
    if len(tokens) == 2 and tokens[1] != "--":
        return tokens[1]
    if len(tokens) == 3 and tokens[1] == "--":
        return tokens[2]
    raise GatewayError("Check the cd command before your VPN command.")


def _strip_leading_cd(raw: str, base_directory: Path, *, check_dirs: bool = True):
    """Strip leading `cd` clauses and return (remaining_statements, remaining_script, folder, stripped)."""
    statements = split_shell_command(raw)
    folder = base_directory
    stripped = False
    remaining_start = 0
    index = 0
    while index < len(statements):
        tokens, op, _clause_text, next_offset = statements[index]
        if tokens[0] != "cd":
            break
        if index + 1 >= len(statements):
            if check_dirs:
                raise GatewayError("Enter the VPN command to run after cd, or set Working folder instead.")
            break
        if op not in {"&&", ";", "\n"}:
            break
        target = _parse_cd_target(tokens)
        if check_dirs:
            next_folder = Path.home().resolve() if target == "~" else (folder / Path(target).expanduser()).resolve()
            if not next_folder.is_dir():
                raise GatewayError(f"Working folder does not exist: {target}")
            folder = next_folder
        stripped = True
        remaining_start = next_offset
        index += 1

    remaining = statements[index:]
    remaining_script = raw[remaining_start:].strip() if stripped else raw.strip()
    return remaining, remaining_script, folder, stripped


def normalize_terminal_input(raw: str, directory: str = "") -> tuple[str, str]:
    """Fold leading `cd` lines/clauses into the working folder and return a clean single-line command."""
    cleaned_dir = directory.strip()
    base = Path(cleaned_dir or Path.home()).expanduser().resolve()
    if cleaned_dir and not base.is_dir():
        raise GatewayError("Choose an existing working folder.")
    remaining, remaining_script, folder, stripped = _strip_leading_cd(raw, base, check_dirs=True)
    effective_dir = str(folder) if stripped else directory
    if not remaining:
        return "", effective_dir
    if "\n" in remaining_script:
        parts = []
        for idx, (_tokens, op, clause_text, _next_offset) in enumerate(remaining):
            parts.append(clause_text)
            if idx + 1 < len(remaining):
                parts.append(";" if op == "\n" else (op or ";"))
        normalized = " ".join(parts).strip()
        return normalized, effective_dir
    return remaining_script, effective_dir


def command_head_tokens(command: str) -> list[str]:
    """Return leading command tokens after skipping any `cd` clauses and `KEY=VAL` assignments."""
    try:
        remaining, _, _, _ = _strip_leading_cd(command, Path.home(), check_dirs=False)
    except GatewayError:
        return command.split()
    if not remaining:
        return []
    tokens = list(remaining[0][0])
    while tokens and _ASSIGNMENT.fullmatch(tokens[0]):
        tokens.pop(0)
    return tokens


def display_command_name(command: str) -> str:
    """Derive a concise display name from a VPN command string."""
    if wg_path := extract_wireguard_config_path(command):
        return f"WireGuard · {Path(wg_path).name}"
    if ovpn := extract_openvpn_command(command):
        return f"OpenVPN · {Path(ovpn[0]).name}"
    tokens = command_head_tokens(command)
    if tokens:
        return Path(tokens[0]).name or tokens[0]
    parts = command.split()
    return (Path(parts[0]).name or parts[0]) if parts else command


def _expand_arg_paths(args: list[str]) -> list[str]:
    """Expand `~/` prefixes in CLI arguments when the target exists on the host."""
    expanded = []
    for arg in args:
        if arg.startswith("~/"):
            candidate = Path(arg).expanduser()
            expanded.append(str(candidate) if candidate.exists() else arg)
        elif "=" in arg:
            key, _, val = arg.partition("=")
            if key.startswith("-") and val.startswith("~/"):
                candidate = Path(val).expanduser()
                expanded.append(f"{key}={candidate}" if candidate.exists() else arg)
            else:
                expanded.append(arg)
        else:
            expanded.append(arg)
    return expanded


@dataclass(frozen=True)
class Config:
    command: str
    interface: str
    port: int
    directory: str = ""
    upstream: str = ""
    terminal: bool = False

    def working_directory(self):
        path = Path(self.directory or Path.home()).expanduser().resolve()
        if not path.is_dir():
            raise GatewayError("Choose an existing working folder.")
        return path

    def resolve_launch(self) -> LaunchSpec:
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", self.interface)
                or self.interface in {UPLINK, CHAIN_UPLINK, *NM_INTERNAL_INTERFACES, "lo", ".", ".."}
                or self.interface.startswith("-")):
            raise GatewayError("Enter the private VPN interface name, for example tun0 or wg0.")
        if not isinstance(self.port, int) or not 1024 <= self.port <= 65535:
            raise GatewayError("Choose a local TCP port from 1024 to 65535.")

        if wg_path := extract_wireguard_config_path(self.command):
            if self.interface != "auto":
                raise GatewayError("Built-in WireGuard mode uses automatic proxy detection. Set VPN interface to auto.")
            if self.terminal:
                raise GatewayError("Built-in WireGuard mode runs automatically without a terminal window.")
            cfg_path = Path(wg_path).expanduser().resolve()
            try:
                parse_wireguard_config(cfg_path)
            except (ValueError, OSError) as error:
                raise GatewayError(str(error)) from error
            return LaunchSpec(
                argv=[sys.executable, str(ROOT / "wg_runner.py")],
                executable=sys.executable,
                directory=None,
                builtin="wireguard",
                config_file=cfg_path,
            )

        if ovpn := extract_openvpn_command(self.command):
            ovpn_path, ask_auth = ovpn
            openvpn_bin = shutil.which("openvpn", path=SYSTEM_PATH)
            if not openvpn_bin:
                raise GatewayError(
                    "OpenVPN is not installed. Install the openvpn package "
                    "(for example sudo dnf install openvpn or sudo apt install openvpn)."
                )
            resolved_exe = os.path.abspath(openvpn_bin)
            cfg_path = Path(ovpn_path).expanduser().resolve()
            try:
                info = inspect_ovpn(cfg_path)
            except (ValueError, OSError) as error:
                raise GatewayError(str(error)) from error
            want_terminal = bool(self.terminal or ask_auth)
            auth_path: Path | None = None
            argv = [resolved_exe, "--config", str(cfg_path)]
            if self.upstream.strip():
                argv.extend(["--mssfix", "1280"])
            if info.needs_auth and not info.has_auth_file and not want_terminal:
                if has_saved_openvpn_auth(cfg_path):
                    auth_path = openvpn_auth_path(cfg_path)
                    argv.extend(["--auth-user-pass", f"{RUNTIME}/openvpn.auth"])
                else:
                    raise GatewayError(
                        "This OpenVPN profile requires a username and password. "
                        "Enter your credentials in the OpenVPN tab or choose 'Ask in a terminal window'."
                    )
            return LaunchSpec(
                argv=argv,
                executable=resolved_exe,
                directory=cfg_path.parent,
                builtin="openvpn",
                config_file=cfg_path,
                auth_file=auth_path,
            )

        explicit_dir = bool(self.directory.strip())
        folder = self.working_directory()
        remaining, remaining_script, folder, cd_stripped = _strip_leading_cd(self.command, folder, check_dirs=True)
        if cd_stripped:
            explicit_dir = True

        from .validation import flatpak_target, validate_native

        if not remaining:
            raise GatewayError("Choose an executable native VPN client.")

        first_tokens, first_op, _, _ = remaining[0]
        is_compound = len(remaining) > 1 or first_op in {"|", "||", "&"}

        if is_compound:
            shell_bin = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
            if not shell_bin or not Path(shell_bin).is_file():
                raise GatewayError("Choose an executable native VPN client.")
            resolved_exe = os.path.abspath(shell_bin)
            resolved = [resolved_exe, "-c", remaining_script]
            validate_native(resolved, executable=resolved_exe, directory=folder)
        else:
            assignments = []
            cmd_tokens = list(first_tokens)
            while cmd_tokens and _ASSIGNMENT.fullmatch(cmd_tokens[0]):
                assignments.append(cmd_tokens.pop(0))
            if not cmd_tokens:
                raise GatewayError("Choose an executable native VPN client.")
            if cmd_tokens[0] == "cd":
                raise GatewayError("Enter the VPN command to run after cd, or set Working folder instead.")

            name = os.path.expanduser(cmd_tokens[0])
            executable = shutil.which(str(folder / name) if "/" in name else name) if name else None

            if assignments:
                env_bin = shutil.which("env")
                if not env_bin:
                    raise GatewayError("The env launcher is required for environment variable assignments.")
                validate_args = [env_bin, *assignments, *cmd_tokens]
                validate_native(validate_args, executable=executable, directory=folder)
            else:
                validate_native(cmd_tokens, executable=executable, directory=folder)

            if not executable:
                raise GatewayError("Choose an executable native VPN client.")
            if Path(executable).name in _FORBIDDEN_LAUNCHERS:
                raise GatewayError("Choose the VPN executable itself.")

            resolved_exe = os.path.abspath(executable)
            expanded_rest = _expand_arg_paths(cmd_tokens[1:])
            if assignments:
                resolved = [os.path.abspath(env_bin), *assignments, resolved_exe, *expanded_rest]
            else:
                resolved = [resolved_exe, *expanded_rest]

        if flatpak_target(resolved) is not None:
            if self.interface != "auto":
                raise GatewayError("Flatpak apps only support local-proxy mode in VPN Dock. Set VPN interface to auto.")
            if self.terminal:
                raise GatewayError("Flatpak apps cannot use Run in terminal window.")
        return LaunchSpec(argv=resolved, executable=resolved_exe, directory=(folder if explicit_dir else None))

    def argv(self):
        return self.resolve_launch().argv


def remove_owned_socket(path, device, inode):
    try:
        current = path.lstat()
        if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == (device, inode):
            path.unlink()
    except FileNotFoundError:
        pass


def find_sing_box():
    instructions = (
        "Install sing-box 1.14 or newer using your distribution’s package manager, or download the Linux "
        "build for your architecture from https://github.com/SagerNet/sing-box/releases. Place the extracted "
        "binary at ~/.local/bin/sing-box and run chmod +x ~/.local/bin/sing-box."
    )
    override = os.environ.get("VPNDOCK_SING_BOX")
    if override:
        executable = shutil.which(os.path.expanduser(override))
        if executable:
            return os.path.abspath(executable)
        raise SingBoxMissingError(f"VPNDOCK_SING_BOX does not point to an executable sing-box.\n\n{instructions}")

    home = Path.home()
    data_home = Path(os.environ.get("XDG_DATA_HOME", ""))
    if not data_home.is_absolute():
        data_home = home / ".local/share"
    launcher_dir = Path(os.environ.get("VPNDOCK_LAUNCHER_DIR", ""))
    bases = (launcher_dir, ROOT.parent) if launcher_dir.is_absolute() else (ROOT.parent,)
    candidates = [base / name for base in bases for name in ("bin/sing-box", "sing-box")]
    candidates.extend((data_home / "vpndock/bin/sing-box", home / ".local/bin/sing-box", "sing-box"))
    for candidate in candidates:
        executable = shutil.which(str(candidate))
        if executable:
            return os.path.abspath(executable)
    raise SingBoxMissingError(instructions)


def dependencies():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise GatewayError("Run VPN Dock on Linux as your desktop user.")
    engine = find_sing_box()
    found = {name: shutil.which(name) for name in (
        "bwrap", "pasta", "nsenter", "unshare", "getsubids", "setpriv", "ip", "ss", "socat", "nft",
    )}
    missing = [name for name, executable in found.items() if not executable]
    if missing:
        raise GatewayError("Missing runtime tools: " + ", ".join(missing))
    try:
        device = Path("/dev/net/tun")
        if not stat.S_ISCHR(device.stat().st_mode) or not os.access(device, os.R_OK | os.W_OK):
            raise OSError
    except OSError as error:
        raise GatewayError("The /dev/net/tun device is not available.") from error
    from .desktop import DesktopError, desktop_dependencies

    try:
        found.update(desktop_dependencies().tools)
    except DesktopError as error:
        raise GatewayError(str(error)) from error
    found["sing-box"] = engine
    return found


def subordinate_id(getsubids, *, group=False):
    username = pwd.getpwuid(os.getuid()).pw_name
    arguments = [getsubids, *(["-g"] if group else []), username]
    owner = os.getgid() if group else os.getuid()
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=3, check=True)
        for line in result.stdout.splitlines():
            _, _, start, size = line.rsplit(maxsplit=3)
            start, size = int(start), int(size)
            candidate = start + (start == owner)
            if 0 < candidate < start + size:
                return candidate
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    kind = "GID" if group else "UID"
    raise GatewayError(f"No delegated {kind} range is configured for {username}. VPN Dock needs one ID for its proxy.")


def proxy_configuration(interface):
    config = {
        "log": {"level": "warn", "disabled": False},
        "inbounds": [{
            "type": "mixed", "listen": "127.0.0.1", "listen_port": MIXED_PORT, "set_system_proxy": False,
        }],
        "route": {
            "rules": [{"network": "udp", "action": "reject"}, {"ip_version": 6, "action": "reject"}],
            "final": "vpn",
        },
    }
    if isinstance(interface, LocalProxy):
        outbound = {"type": interface.scheme, "tag": "vpn", "server": interface.host,
                    "server_port": interface.port, "connect_timeout": "8s"}
        if interface.scheme == "socks":
            outbound.update(version="5", network="tcp")
        config["outbounds"] = [outbound]
    else:
        config["outbounds"] = [{
            "type": "direct", "tag": "vpn", "bind_interface": interface,
            "domain_resolver": "doh", "connect_timeout": "8s",
        }]
        config["dns"] = {
            "servers": [{
                "type": "https", "tag": "doh", "server": RESOLVER,
                "tls": {"server_name": "cloudflare-dns.com"}, "detour": "vpn",
            }],
            "final": "doh", "strategy": "ipv4_only",
        }
    return config


def receive_exact(conn, length):
    data = bytearray()
    while len(data) < length:
        block = conn.recv(length - len(data))
        if not block:
            raise OSError("Incomplete proxy handshake.")
        data.extend(block)
    return bytes(data)


class BridgeHandler(socketserver.BaseRequestHandler):
    def _tcp_only(self, upstream):
        # HTTP is passed through. SOCKS5 must report UDP as unsupported rather
        # than provide a loopback UDP address that cannot cross the TCP bridge.
        if self.request.recv(1, socket.MSG_PEEK) != b"\x05":
            return True
        greeting = receive_exact(self.request, 2)
        upstream.sendall(greeting + receive_exact(self.request, greeting[1]))
        selected = receive_exact(upstream, 2)
        self.request.sendall(selected)
        if selected != b"\x05\x00":
            return False
        request = receive_exact(self.request, 4)
        if request[:3] != b"\x05\x01\x00":
            self.request.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return False
        upstream.sendall(request)
        return True

    def handle(self):
        gate = self.server.gateway
        if not gate.ready.is_set() or not self.server.slots.acquire(blocking=False):
            return
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                upstream.settimeout(4)
                upstream.connect(str(gate.upstream))
                self.request.settimeout(4)
                if not self._tcp_only(upstream):
                    return
                upstream.settimeout(30)
                self.request.settimeout(30)
                sockets = {self.request: upstream, upstream: self.request}
                active = set(sockets)
                while active and gate.ready.is_set():
                    readable, _, _ = select.select(list(active), [], [], 0.25)
                    for source in readable:
                        data = source.recv(65536)
                        if data:
                            sockets[source].sendall(data)
                        else:
                            active.remove(source)
                            sockets[source].shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            self.server.slots.release()


class Bridge(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, gateway, port):
        self.gateway = gateway
        self.slots = threading.BoundedSemaphore(64)
        super().__init__(("127.0.0.1", port), BridgeHandler, bind_and_activate=False)
        try:
            self.server_bind()
        except OSError:
            self.server_close()
            raise


def stop_group(process):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=2)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


class Gateway:
    def __init__(self, config, *, output=None):
        self.config = config
        self.output = output or (lambda _source, _line: None)
        self.ready = threading.Event()
        self.files = ExitStack()
        self.processes = []
        self.readers = {}
        self.serving = False
        self.vpn_interface = None
        self._holder = None
        self._launch = None
        self.upstream_udp_supported = None
        self.proxy = None
        self.relay = None
        self.relay_inode = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._stop_proxy()
        if self.serving:
            self.bridge.shutdown()
        for process in reversed(self.processes.copy()):
            self._stop_process(process)
        self.files.close()

    def _spawn(self, source, args, *, fds=(), stdin=subprocess.DEVNULL):
        env = {key: value for key, value in os.environ.items()
               if key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"}
               and key not in {"RES_OPTIONS", "LOCALDOMAIN", "HOSTALIASES",
                               "VPNDOCK_EXPORT_SOCKET", "VPNDOCK_EXPORT_PORT"}}
        child = subprocess.Popen(
            [sys.executable, str(ROOT / "guard.py"), str(os.getpid()), *args],
            cwd=Path.home(), env=env, stdin=stdin, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True, pass_fds=fds,
        )
        self.processes.append(child)

        def drain():
            with child.stdout:
                while raw := child.stdout.readline(4096):
                    line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", raw.decode(errors="replace")).strip()
                    if line:
                        self.output(source, line)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        self.readers[child] = reader
        return child

    def _stop_process(self, process):
        stop_group(process)
        self.processes.remove(process)
        self.readers.pop(process).join(0.3)

    def _wait(self, check, stop, timeout, message):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not stop.is_set():
            result = check()
            if result:
                return result
            stop.wait(0.15)
        if stop.is_set():
            raise InterruptedError("Stopped.")
        raise GatewayError(message)

    def _namespace(self, fd, data):
        if self.client.poll() is not None:
            raise GatewayError("Could not create the private VPN desktop. See Activity for details.")
        if select.select([fd], [], [], 0)[0]:
            chunk = os.read(fd, 4096)
            if not chunk:
                raise GatewayError("The private desktop did not report its process ID.")
            data.extend(chunk)
            try:
                return int(json.loads(data)["child-pid"])
            except json.JSONDecodeError:
                pass
        return None

    def start(self, stop):
        if stop.is_set():
            raise InterruptedError("Stopped.")
        if "VPNDOCK_EXPORT_SOCKET" in os.environ or "VPNDOCK_EXPORT_PORT" in os.environ:
            raise GatewayError("Open VPN Dock directly and enter Proxy A in the SOCKS5 field.")
        launch = self.config.resolve_launch()
        self._launch = launch
        self.upstream_udp_supported = None
        upstream = Upstream.parse(self.config.upstream)
        self.tools = dependencies()
        if (upstream and upstream.host.lower().rstrip(".") in {"127.0.0.1", "localhost"}
                and upstream.port == self.config.port):
            raise GatewayError("Use different endpoints for the upstream SOCKS5 proxy and VPN Dock's output.")
        self.directory = Path(self.files.enter_context(tempfile.TemporaryDirectory(prefix="vpndock-", dir="/tmp")))
        self.desktop_work = self.directory / "application"
        self.desktop_work.mkdir(mode=0o700)
        try:
            self.bridge = Bridge(self, self.config.port)
        except OSError as error:
            raise GatewayError(f"Cannot reserve 127.0.0.1:{self.config.port}: {error.strerror}.") from error
        self.files.callback(self.bridge.server_close)
        self.upstream = self.directory / "proxy.sock"
        self._start_client(launch, stop)
        self._install_kill_switch()
        if upstream:
            self.uplink_processes = start_chained(self, upstream, stop)
            if launch.builtin == "wireguard" and self.upstream_udp_supported is False:
                self.output(
                    "VPN Dock",
                    "Warning: WireGuard requires UDP, but Upstream SOCKS5 is TCP-only. "
                    "Use OpenVPN (TCP) or leave Upstream SOCKS5 empty for direct mode.",
                )
        else:
            self.uplink_processes = [self._spawn("Uplink", [
                self.tools["pasta"], "-f", "--config-net", "--no-map-gw", "--no-netns-quit", "-4",
                "-t", "none", "-u", "none", "-T", "none", "-U", "none", "-I", UPLINK,
                str(self.client_pid),
            ])]
        base = CHAIN_UPLINK if upstream else UPLINK
        self._wait(lambda: self._uplink_ready(base), stop, 12, "The private uplink did not install an IPv4 route.")
        (self.desktop_work / "uplink-ready").touch()
        self._wait_for_vpn(stop)

    def _wait_for_vpn(self, stop):
        if self.config.interface == "auto":
            self.output("VPN Dock", "Waiting for a tunnel route or a local proxy owned by the VPN client.")
        else:
            self.output("VPN Dock", f"Waiting for {self.config.interface} to have a usable IPv4 route. Connect in the VPN client if needed.")
        next_scan = 0
        pending_policy = None
        while not stop.is_set():
            automatic = self.config.interface == "auto"
            identity = self._vpn_identity(allow_policy=not automatic)
            if identity is None and automatic and time.monotonic() >= next_scan:
                policy = self._vpn_identity()
                if policy is not None:
                    if policy == pending_policy:
                        identity = policy
                    pending_policy = policy
                else:
                    pending_policy = None
                    local = self._local_proxies(detect=True)
                    identity = self._choose_local_proxy(local)
                next_scan = time.monotonic() + 1
            if identity is not None:
                if self._start_proxy(identity, stop):
                    return
                self._allow_egress(None)
                self._stop_proxy()
            stop.wait(0.25)
        raise InterruptedError("Stopped.")

    def _start_user_namespace(self, stop, *, include_net=False):
        uid = subordinate_id(self.tools["getsubids"])
        gid = subordinate_id(self.tools["getsubids"], group=True)
        host_net = os.stat("/proc/self/ns/net").st_ino
        command = [
            self.tools["unshare"], "--map-root-user",
            f"--map-users={PROXY_ID}:{uid}:1", f"--map-groups={PROXY_ID}:{gid}:1",
            *(["--net"] if include_net else []), "--", "/usr/bin/sleep", "infinity",
        ]
        holder = self._spawn("User namespace", command)
        self._holder = holder

        def mappings_ready():
            if holder.poll() is not None:
                raise GatewayError("Could not configure the rootless user namespace. Check subordinate UID/GID support.")
            maps_ok = all(
                (PROXY_ID, value, 1) in [
                    tuple(map(int, line.split()))
                    for line in Path(f"/proc/{holder.pid}/{kind}_map").read_text().splitlines()
                ]
                for kind, value in (("uid", uid), ("gid", gid))
            )
            if not maps_ok:
                return False
            if include_net:
                return os.stat(f"/proc/{holder.pid}/ns/net").st_ino != host_net
            return True

        self._wait(mappings_ready, stop, 5, "Could not initialize the isolated proxy identity.")
        user = self.files.enter_context(open(f"/proc/{holder.pid}/ns/user", "rb")).fileno()
        if include_net:
            net = self.files.enter_context(open(f"/proc/{holder.pid}/ns/net", "rb")).fileno()
            if os.fstat(net).st_ino == host_net:
                raise GatewayError("Refused to start the VPN in the host network.")
            return holder, user, net
        return holder, user

    def _start_flatpak_client(self, launch, flatpak, stop):
        from .validation import private_flatpak_args, running_flatpak

        if self.config.interface != "auto":
            raise GatewayError("Flatpak apps only support local-proxy mode in VPN Dock. Set VPN interface to auto.")
        if self.config.terminal:
            raise GatewayError("Flatpak apps cannot use Run in terminal window.")
        executable, app_id, app_index = flatpak
        if running_flatpak(executable, app_id):
            raise GatewayError(f"{app_id} is already running. Close its other windows and retry.")
        launch_args, direct = private_flatpak_args(launch.argv, app_id, app_index)
        self.output("VPN Dock", f"Starting Flatpak {app_id} in local-proxy mode inside the private network.")
        if direct:
            self.output("VPN Dock", "Launching the Flatpak executable directly instead of delegating over D-Bus.")

        holder, user, net = self._start_user_namespace(stop, include_net=True)
        self.namespace_fds = (user, net)
        self.client_pid = holder.pid
        self._network(self.tools["ip"], "link", "set", "lo", "up")

        (self.desktop_work / "resolv.conf").write_text(f"nameserver {RESOLVER}\noptions timeout:3 attempts:2\n")
        nss = Path("/etc/nsswitch.conf")
        if nss.is_file():
            config = re.sub(r"(?m)^[ \t]*hosts[ \t]*:.*$", "", nss.read_text(errors="replace"))
        else:
            config = ""
        (self.desktop_work / "nsswitch.conf").write_text(config + "\nhosts: files dns\n")
        (self.desktop_work / "app-state").mkdir(mode=0o700, exist_ok=True)

        read_fd, write_fd = os.pipe()
        try:
            command = [
                *self._enter(), self.tools["bwrap"], "--unshare-user", "--unshare-pid",
                "--uid", str(os.getuid()), "--gid", str(os.getgid()), "--cap-drop", "ALL",
                "--die-with-parent", "--info-fd", str(write_fd),
                "--bind", "/", "/", "--dev-bind", "/dev", "/dev", "--proc", "/proc",
            ]
            for directory in dict.fromkeys(
                Path(path).resolve()
                for path in ("/run/systemd/resolve", "/run/nscd", "/var/run/nscd", "/run/dbus")
            ):
                if directory.is_dir():
                    command.extend(("--tmpfs", str(directory)))
            command.extend((
                "--unsetenv", "DBUS_SYSTEM_BUS_ADDRESS",
                "--unsetenv", "DBUS_SESSION_BUS_ADDRESS",
                "--ro-bind", str(self.desktop_work / "resolv.conf"), str(Path("/etc/resolv.conf").resolve()),
            ))
            if nss.exists():
                command.extend(("--ro-bind", str(self.desktop_work / "nsswitch.conf"), str(nss.resolve())))
            runtime = os.environ.get("XDG_RUNTIME_DIR")
            if runtime:
                bus = Path(runtime) / "bus"
                if bus.is_socket():
                    command.extend(("--ro-bind", "/dev/null", str(bus)))
            command.extend((
                "--chdir", str(launch.directory or self.config.working_directory()), "--",
                sys.executable, str(ROOT / "flatpak_runner.py"),
                str(self.desktop_work / "uplink-ready"),
                str(self.desktop_work / "app-state" / "app.pid"),
                *launch_args,
            ))
            self.client = self._spawn("VPN", command, fds=(*self.namespace_fds, write_fd))
        except BaseException:
            os.close(read_fd)
            raise
        finally:
            os.close(write_fd)

        try:
            data = bytearray()
            sandbox_pid = self._wait(lambda: self._namespace(read_fd, data), stop, 8,
                                     "Could not start the Flatpak sandbox inside the private network.")
        finally:
            os.close(read_fd)
        self.desktop_fds = tuple(
            self.files.enter_context(open(f"/proc/{sandbox_pid}/ns/{name}", "rb")).fileno()
            for name in ("mnt", "pid")
        )

    def _start_client(self, launch, stop):
        from .validation import flatpak_target

        if flatpak := flatpak_target(launch.argv):
            self._start_flatpak_client(launch, flatpak, stop)
            return

        from .desktop import (
            DesktopError, HOME, desktop_keyring, desktop_mounts, desktop_profile,
            ensure_desktop_icon_alias, terminal_command,
        )

        _holder, user = self._start_user_namespace(stop)
        read_fd, write_fd = os.pipe()
        stdin = subprocess.DEVNULL
        try:
            auth_dir = openvpn_auth_dir()
            if launch.builtin == "wireguard":
                folder = HOME
                try:
                    wg_profile = parse_wireguard_config(launch.config_file)
                    wg_cfg = build_singbox_wireguard_config(wg_profile, listen_port=WG_PROXY_PORT)
                    wg_json = self.desktop_work / "wg-singbox.json"
                    fd = os.open(wg_json, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump(wg_cfg, stream)
                    mounts = desktop_mounts(
                        self.desktop_work, RESOLVER,
                        CHAIN_UPLINK if self.config.upstream else UPLINK,
                        working_directory=None,
                        require_display=False,
                        executable=None,
                        command_args=(),
                        keyring=None, profile=None,
                        sing_box=self.tools["sing-box"],
                        protected_extra=(auth_dir,),
                        minimal=True,
                    )
                    run_args = [sys.executable, str(ROOT / "wg_runner.py"), f"{RUNTIME}/sing-box", str(wg_json)]
                    self.output("VPN Dock", f"Starting built-in WireGuard ({summarize_wireguard_profile(wg_profile)}).")
                except (DesktopError, ValueError, OSError) as error:
                    raise GatewayError(str(error)) from error
            else:
                ovpn_parsed = extract_openvpn_command(self.config.command) if launch.builtin == "openvpn" else None
                use_terminal = bool(self.config.terminal or (ovpn_parsed and ovpn_parsed[1]))
                headless_ovpn = launch.builtin == "openvpn" and not use_terminal
                folder = launch.directory if launch.directory is not None else HOME
                try:
                    if headless_ovpn:
                        keyring = None
                        profile = None
                    else:
                        keyring = self.files.enter_context(desktop_keyring(launch.executable))
                        profile = self.files.enter_context(desktop_profile(launch.executable))
                        ensure_desktop_icon_alias(launch.executable)
                    mounts = desktop_mounts(
                        self.desktop_work, RESOLVER,
                        CHAIN_UPLINK if self.config.upstream else UPLINK,
                        working_directory=str(launch.directory) if launch.directory is not None else None,
                        require_display=use_terminal,
                        executable=launch.executable,
                        command_args=launch.argv,
                        keyring=keyring, profile=profile,
                        openvpn_auth=launch.auth_file,
                        protected_extra=(auth_dir,),
                        minimal=headless_ovpn,
                    )
                    run_args = (
                        terminal_command(launch.argv, working_directory=folder)
                        if use_terminal else launch.argv
                    )
                    if keyring is not None:
                        stdin = keyring.unlock_pipe()
                except DesktopError as error:
                    raise GatewayError(str(error)) from error
            command = [
                self.tools["bwrap"], "--userns", str(user), "--uid", "0", "--gid", "0",
                "--unshare-net", "--unshare-pid", "--die-with-parent",
                "--cap-add", "CAP_NET_ADMIN", "--cap-add", "CAP_NET_RAW",
                "--cap-add", "CAP_SETUID", "--cap-add", "CAP_SETGID",
                # A private UID 0 can then set up child user namespaces for
                # desktop helpers such as sandboxed image decoders.
                "--cap-add", "CAP_SETFCAP", "--info-fd", str(write_fd),
                *mounts, "--chdir", str(folder), "--", sys.executable, str(ROOT / "desktop.py"),
                str(self.desktop_work / "uplink-ready"), *run_args,
            ]
            self.client = self._spawn("VPN", command, fds=(user, write_fd,), stdin=stdin)
        except BaseException:
            os.close(read_fd)
            raise
        finally:
            os.close(write_fd)
            if stdin != subprocess.DEVNULL:
                stdin.close()
        try:
            data = bytearray()
            self.client_pid = self._wait(lambda: self._namespace(read_fd, data), stop, 8,
                                         "Could not create a rootless VPN namespace.")
        finally:
            os.close(read_fd)
        net = self.files.enter_context(open(f"/proc/{self.client_pid}/ns/net", "rb")).fileno()
        if os.fstat(net).st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise GatewayError("Refused to start the VPN in the host network.")
        if os.fstat(user).st_ino != os.stat(f"/proc/{self.client_pid}/ns/user").st_ino:
            raise GatewayError("The private VPN desktop did not use the reserved user namespace.")
        self.namespace_fds = (user, net)
        self.desktop_fds = tuple(
            self.files.enter_context(open(f"/proc/{self.client_pid}/ns/{name}", "rb")).fileno()
            for name in ("mnt", "pid")
        )

    def _enter(self, *args):
        user, net = self.namespace_fds
        return [self.tools["nsenter"], f"--user=/proc/self/fd/{user}", f"--net=/proc/self/fd/{net}",
                "--preserve-credentials", "--", *args]

    def _local_proxies(self, *, detect=False):
        user, net = self.namespace_fds
        mount, pid = self.desktop_fds
        command = [self.tools["nsenter"], f"--user=/proc/self/fd/{user}", f"--net=/proc/self/fd/{net}",
                   f"--mount=/proc/self/fd/{mount}", f"--pid=/proc/self/fd/{pid}",
                   "--preserve-credentials", "--", sys.executable, str(ROOT / "local_proxy.py"),
                   str(self.desktop_work / "app-state/app.pid"), self.tools["ss"],
                   "detect" if detect else "list", str(MIXED_PORT), str(RELAY_PORT)]
        try:
            reply = subprocess.run(command, pass_fds=(*self.namespace_fds, *self.desktop_fds),
                                   capture_output=True, text=True, timeout=4 if detect else 2, check=True)
            result = json.loads(reply.stdout)
            return [LocalProxy(**item) for item in result] if detect else [tuple(item) for item in result]
        except (OSError, ValueError, subprocess.SubprocessError):
            return []

    @staticmethod
    def _choose_local_proxy(candidates):
        if not candidates:
            return None
        preferred = [candidate for candidate in candidates if candidate.advertised] or candidates
        choices = [candidate for candidate in preferred if candidate.scheme == "socks"] or preferred
        return min(choices, key=lambda candidate: (candidate.port, candidate.host))

    def _network(self, *args, input_text=None):
        try:
            result = subprocess.run(self._enter(*args), pass_fds=self.namespace_fds, input=input_text,
                                    capture_output=True, text=True, timeout=4)
        except (OSError, subprocess.SubprocessError) as error:
            raise GatewayError("A private network command could not run.") from error
        if result.returncode:
            detail = result.stderr.strip().splitlines()
            raise GatewayError(f"Could not configure the private network: {''.join(detail[:1])[:240]}")
        return result.stdout

    def _ip(self, *args):
        try:
            result = subprocess.run(self._enter(self.tools["ip"], "-j", *args), pass_fds=self.namespace_fds,
                                    capture_output=True, text=True, timeout=2)
            return json.loads(result.stdout) if result.returncode == 0 else []
        except (subprocess.TimeoutExpired, ValueError):
            return []

    def _uplink_ready(self, interface):
        self._require_alive()
        expected = self._ip("-4", "route", "get", RESOLVER)
        return bool(expected and expected[0].get("dev") == interface)

    @staticmethod
    def _vpn_link(link):
        if link["ifname"] in {UPLINK, CHAIN_UPLINK, *NM_INTERNAL_INTERFACES, "lo"}:
            return False
        info = link.get("linkinfo", {})
        kind = info.get("info_kind")
        return kind in {"wireguard", "ovpn", "ovpn-dco"} or (
            kind == "tun" and info.get("info_data", {}).get("type") in {"tun", "tap"}
        )

    def _vpn_identity(self, *, allow_policy=True):
        self._require_alive()
        name = self.config.interface
        active = self._ip("-4", "route", "get", RESOLVER, "uid", str(PROXY_ID))
        active_name = active[0].get("dev") if active else None
        command = ("-d", "link", "show") if name == "auto" else ("-d", "link", "show", "dev", name)
        links = [link for link in self._ip(*command)
                 if self._vpn_link(link) and "UP" in link.get("flags", ())]
        for link in links:
            if link["ifname"] == active_name:
                return active_name, link["ifindex"]
        if not allow_policy:
            return None

        # Policy routing can leave the base path as the unbound answer while
        # exposing an actual default route for sockets bound to the VPN link.
        candidates = []
        for link in links:
            device = link["ifname"]
            routes = self._ip("-4", "route", "show", "table", "all", "dev", device)
            if not any(route.get("dst") == "default" and route.get("type", "unicast") == "unicast"
                       for route in routes):
                continue
            bound = self._ip("-4", "route", "get", RESOLVER, "oif", device, "uid", str(PROXY_ID))
            if bound and bound[0].get("dev") == device:
                candidates.append((device, link["ifindex"]))
        return candidates[0] if len(candidates) == 1 else None

    def _require_alive(self):
        if self._holder is not None and self._holder.poll() is not None:
            raise GatewayError("The private namespace stopped.")
        if self.client.poll() is not None:
            raise GatewayError("The VPN client exited. See its output for details.")
        if any(process.poll() is not None for process in self.uplink_processes):
            raise GatewayError("The private uplink stopped.")

    def _install_kill_switch(self):
        # The process that creates egress sockets runs under the delegated UID.
        # An empty set drops its outbound traffic before any proxy can start.
        self._network(self.tools["nft"], "-f", "-", input_text=f"""
table inet vpndock_egress {{
    set vpn {{ type iface_index; }}
    set client_proxy {{ type ipv4_addr . inet_service; }}
    chain route_egress {{
        type route hook output priority -155; policy accept;
    }}
    chain output {{
        type filter hook output priority -5; policy accept;
        meta skuid {PROXY_ID} oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {MIXED_PORT} accept
        meta skuid {PROXY_ID} oifname "lo" ip daddr . tcp dport @client_proxy accept
        meta skuid {PROXY_ID} oifname {{ "{UPLINK}", "{CHAIN_UPLINK}", "{NM_BRIDGE}", "{NM_VETH_PORT}", "{NM_VETH_PEER}" }} counter drop
        meta skuid {PROXY_ID} meta oif @vpn ip protocol tcp accept
        meta skuid {PROXY_ID} counter drop
    }}
}}
""")

    @staticmethod
    def _extract_redirect_bypass_mark(ruleset):
        nat_outputs = set()
        rules_by_chain = {}
        for item in ruleset.get("nftables", ()):
            if chain := item.get("chain"):
                if (chain.get("table") != "vpndock_egress"
                        and chain.get("family") in {"inet", "ip"}
                        and chain.get("type") == "nat"
                        and chain.get("hook") == "output"):
                    nat_outputs.add((chain["family"], chain["table"], chain["name"]))
            elif rule := item.get("rule"):
                key = (rule.get("family"), rule.get("table"), rule.get("chain"))
                rules_by_chain.setdefault(key, []).append(rule.get("expr", ()))
        for key in sorted(nat_outputs):
            rules = rules_by_chain.get(key, ())
            if not any("redirect" in expr for rule in rules for expr in rule):
                continue
            for rule in rules:
                if not any("return" in expr or "accept" in expr for expr in rule):
                    continue
                matches = [expr["match"] for expr in rule if "match" in expr]
                if len(matches) != 1:
                    continue
                match = matches[0]
                right = match.get("right")
                if (match.get("op") == "=="
                        and match.get("left") == {"meta": {"key": "mark"}}
                        and type(right) is int and 0 < right <= 0xFFFFFFFF):
                    return right
        return None

    def _redirect_bypass_mark(self):
        try:
            output = self._network(self.tools["nft"], "-j", "list", "ruleset")
            return self._extract_redirect_bypass_mark(json.loads(output))
        except (GatewayError, ValueError):
            return None

    def _allow_egress(self, identity):
        rules = (
            "flush set inet vpndock_egress vpn\n"
            "flush set inet vpndock_egress client_proxy\n"
            "flush chain inet vpndock_egress route_egress\n"
        )
        if isinstance(identity, LocalProxy):
            host = ipaddress.IPv4Address(identity.host)
            if not host.is_loopback or not 1 <= identity.port <= 65535:
                raise GatewayError("The client proxy endpoint is outside IPv4 loopback.")
            rules += f"add element inet vpndock_egress client_proxy {{ {host} . {identity.port} }}\n"
        elif identity is not None:
            rules += f"add element inet vpndock_egress vpn {{ {int(identity[1])} }}\n"
            if (mark := self._redirect_bypass_mark()) is not None:
                # Clients using nftables auto_redirect (such as sing-box / Lantern)
                # redirect output TCP sockets to a local listener, which breaks
                # SO_BINDTODEVICE on the VPN TUN and our egress kill switch.
                # Marking already VPN-bound proxy packets lets them enter the TUN.
                rules += (
                    f"add rule inet vpndock_egress route_egress "
                    f"meta skuid {PROXY_ID} meta oif @vpn ip protocol tcp meta mark set {mark:#x}\n"
                )
        self._network(self.tools["nft"], "-f", "-", input_text=rules)

    def _egress_active(self, identity):
        if isinstance(identity, LocalProxy):
            self._require_alive()
            return (identity.host, identity.port, identity.inode) in self._local_proxies()
        return self._vpn_identity() == identity

    def _proxy_user(self, *args):
        return self._enter(*self._drop_proxy_privileges(), *args)

    def _drop_proxy_privileges(self):
        return [self.tools["setpriv"], "--no-new-privs", "--bounding-set=-all",
                "--inh-caps=-all", "--ambient-caps=-all", "--clear-groups",
                f"--reuid={PROXY_ID}", f"--regid={PROXY_ID}", "--"]

    def _start_proxy(self, identity, stop):
        self._allow_egress(identity)
        local = isinstance(identity, LocalProxy)
        # The restricted UID cannot traverse the owner's temp directories.
        # Pass the executable and configuration as already-open descriptors.
        config = os.memfd_create("vpndock-egress", os.MFD_CLOEXEC)
        with os.fdopen(config, "w+b") as profile, open(self.tools["sing-box"], "rb") as engine:
            profile.write(json.dumps(proxy_configuration(identity if local else identity[0])).encode())
            profile.flush()
            os.fchmod(config, 0o444)
            profile.seek(0)
            descriptors = (engine.fileno(), profile.fileno())
            self.proxy = self._spawn("Proxy", self._enter(
                sys.executable, str(ROOT / "proxy_worker.py"), *(str(fd) for fd in descriptors),
                *self._drop_proxy_privileges(), f"/proc/self/fd/{descriptors[0]}",
                "run", "-c", f"/proc/self/fd/{descriptors[1]}",
            ), fds=(*self.namespace_fds, *descriptors))
        self.relay = self._spawn("Relay", self._enter(self.tools["socat"],
            f"UNIX-LISTEN:{self.upstream},fork,mode=0600", f"TCP4:127.0.0.1:{MIXED_PORT}"),
            fds=self.namespace_fds)

        def check():
            if self.proxy.poll() is not None or self.relay.poll() is not None:
                raise GatewayError("The local proxy or relay could not start.")
            try:
                if self.relay_inode is None:
                    info = self.upstream.lstat()
                    if stat.S_ISSOCK(info.st_mode):
                        self.relay_inode = (info.st_dev, info.st_ino)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                    conn.settimeout(0.4)
                    conn.connect(str(self.upstream))
                    conn.sendall(b"\x05\x01\x00")
                    return conn.recv(2) == b"\x05\x00"
            except OSError:
                return False

        self._wait(check, stop, 10, "The local proxy did not become ready.")
        if not self._egress_active(identity):
            return False
        self.vpn_interface = identity
        if not self.serving:
            self.bridge.server_activate()
            thread = threading.Thread(target=self.bridge.serve_forever, kwargs={"poll_interval": 0.15}, daemon=True)
            thread.start()
            self.serving = True
        address = f"127.0.0.1:{self.config.port}"
        self.ready.set()
        source = (f"client {identity.scheme.upper()} proxy at {identity.host}:{identity.port}"
                  if local else f"VPN interface {identity[0]}")
        self.output("VPN Dock", f"Local proxies ready on {address} via {source} · TCP/IPv4.")
        return True

    def _stop_proxy(self):
        self.ready.clear()
        for process in (self.relay, self.proxy):
            if process is not None:
                self._stop_process(process)
        self.proxy = self.relay = self.vpn_interface = None
        if self.relay_inode is not None:
            remove_owned_socket(self.upstream, *self.relay_inode)
            self.relay_inode = None

    def follow(self, stop):
        while not stop.wait(0.25):
            if self.proxy.poll() is not None or self.relay.poll() is not None:
                raise GatewayError("The proxy or relay stopped.")
            identity = self.vpn_interface
            if (not self._egress_active(identity)
                    or (isinstance(identity, LocalProxy) and self._vpn_identity() is not None)):
                self._allow_egress(None)
                self._stop_proxy()
                self.output("VPN Dock", "The selected VPN path changed. Waiting for an active tunnel or client proxy.")
                self._wait_for_vpn(stop)
