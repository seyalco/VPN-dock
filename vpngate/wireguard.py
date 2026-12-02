"""Parse WireGuard .conf files and build sing-box WireGuard endpoint configs."""

import base64
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import shlex

WG_VIRTUAL_CMD = "vpndock-wg"
WG_PROXY_PORT = 39822
DEFAULT_WG_MTU = 1320
MAX_WG_CONFIG_BYTES = 256 * 1024


@dataclass(frozen=True)
class WireGuardPeer:
    public_key: str
    endpoint_host: str
    endpoint_port: int
    allowed_ips: tuple[str, ...]
    preshared_key: str = ""
    persistent_keepalive: int = 0
    reserved: tuple[int, int, int] | None = None


@dataclass(frozen=True)
class WireGuardProfile:
    path: Path
    private_key: str
    addresses: tuple[str, ...]
    dns: tuple[str, ...]
    mtu: int
    peers: tuple[WireGuardPeer, ...]


def _strip_comment(line: str) -> str:
    indexes = [pos for marker in ("#", ";") if (pos := line.find(marker)) != -1]
    if indexes:
        line = line[:min(indexes)]
    return line.strip()


def _validate_key(raw: str, label: str) -> str:
    value = raw.strip()
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError(f"Invalid WireGuard {label}: must be valid base64.") from error
    if len(decoded) != 32:
        raise ValueError(f"Invalid WireGuard {label}: expected a 32-byte key.")
    return value


def _parse_reserved(raw: str) -> tuple[int, int, int]:
    value = raw.strip()
    if "," in value:
        parts = [part.strip() for part in value.split(",")]
        if len(parts) != 3:
            raise ValueError("Invalid WireGuard Reserved field: expected 3 bytes.")
        try:
            octets = tuple(int(part) for part in parts)
        except ValueError as error:
            raise ValueError("Invalid WireGuard Reserved field: bytes must be integers.") from error
        if any(octet < 0 or octet > 255 for octet in octets):
            raise ValueError("Invalid WireGuard Reserved field: values must be 0 to 255.")
        return octets  # type: ignore[return-value]
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("Invalid WireGuard Reserved field.") from error
    if len(decoded) != 3:
        raise ValueError("Invalid WireGuard Reserved field: expected 3 bytes.")
    return decoded[0], decoded[1], decoded[2]


def _parse_endpoint(raw: str) -> tuple[str, int]:
    value = raw.strip()
    host, sep, port_text = value.rpartition(":")
    if not sep or not host or not port_text:
        raise ValueError("Invalid WireGuard Peer Endpoint: expected host:port.")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError("Invalid WireGuard Peer Endpoint IPv6 brackets.")
        host = host[1:-1]
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as error:
            raise ValueError("Invalid WireGuard Peer IPv6 endpoint address.") from error
        host = str(ip)
    elif any(ch.isspace() for ch in host):
        raise ValueError("Invalid WireGuard Peer Endpoint hostname.")
    try:
        port = int(port_text)
    except ValueError as error:
        raise ValueError("Invalid WireGuard Peer Endpoint port.") from error
    if not 1 <= port <= 65535:
        raise ValueError("Invalid WireGuard Peer Endpoint port: expected 1 to 65535.")
    return host, port


def _parse_addresses(items: list[str]) -> tuple[str, ...]:
    parsed = []
    for chunk in items:
        for raw in chunk.split(","):
            token = raw.strip()
            if not token:
                continue
            try:
                iface = ipaddress.ip_interface(token)
            except ValueError as error:
                raise ValueError(f"Invalid WireGuard interface Address: {token}") from error
            formatted = str(iface)
            if formatted not in parsed:
                parsed.append(formatted)
    if not parsed:
        raise ValueError("WireGuard [Interface] section is missing an Address.")
    return tuple(parsed)


def _parse_dns(items: list[str]) -> tuple[str, ...]:
    servers = []
    for chunk in items:
        for raw in chunk.split(","):
            token = raw.strip()
            if not token:
                continue
            try:
                ip = str(ipaddress.ip_address(token))
            except ValueError:
                continue
            if ip not in servers:
                servers.append(ip)
    return tuple(servers)


def _parse_allowed_ips(items: list[str]) -> tuple[str, ...]:
    if not items:
        return ("0.0.0.0/0", "::/0")
    networks = []
    for chunk in items:
        for raw in chunk.split(","):
            token = raw.strip()
            if not token:
                continue
            try:
                net = str(ipaddress.ip_network(token, strict=False))
            except ValueError as error:
                raise ValueError(f"Invalid WireGuard Peer AllowedIPs entry: {token}") from error
            if net not in networks:
                networks.append(net)
    return tuple(networks) if networks else ("0.0.0.0/0", "::/0")


def parse_wireguard_config(path: str | Path) -> WireGuardProfile:
    """Parse a WireGuard .conf file into a validated WireGuardProfile."""
    cfg_path = Path(path).expanduser()
    try:
        info = cfg_path.stat()
    except OSError as error:
        raise ValueError(f"Cannot read WireGuard config file: {cfg_path}") from error
    if not cfg_path.is_file():
        raise ValueError(f"Choose a valid WireGuard .conf file: {cfg_path}")
    if info.st_size > MAX_WG_CONFIG_BYTES:
        raise ValueError("WireGuard config file is too large.")
    try:
        text = cfg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"Could not read WireGuard config file as UTF-8: {cfg_path}") from error

    section = ""
    iface_private = ""
    iface_addresses: list[str] = []
    iface_dns: list[str] = []
    iface_mtu = DEFAULT_WG_MTU
    iface_reserved: tuple[int, int, int] | None = None
    peers_raw: list[dict[str, object]] = []
    current_peer: dict[str, object] | None = None

    for raw_line in text.splitlines():
        line = _strip_comment(raw_line)
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip().casefold()
            if header == "interface":
                section = "interface"
                current_peer = None
            elif header == "peer":
                section = "peer"
                current_peer = {"allowed": []}
                peers_raw.append(current_peer)
            else:
                # Ignore wireproxy/extension sections such as [Socks5] or [http].
                section = "other"
                current_peer = None
            continue
        if section not in {"interface", "peer"} or "=" not in line:
            continue
        key, _, value = line.partition("=")
        k = key.strip().casefold()
        v = value.strip()
        if section == "interface":
            if k == "privatekey":
                iface_private = v
            elif k == "address":
                iface_addresses.append(v)
            elif k == "dns":
                iface_dns.append(v)
            elif k == "mtu" and v:
                try:
                    mtu_val = int(v)
                except ValueError as error:
                    raise ValueError("Invalid WireGuard MTU value.") from error
                if not 1280 <= mtu_val <= 1500:
                    raise ValueError("WireGuard MTU must be between 1280 and 1500.")
                iface_mtu = mtu_val
            elif k == "reserved" and v:
                iface_reserved = _parse_reserved(v)
        elif current_peer is not None:
            if k == "allowedips":
                allowed = current_peer["allowed"]
                assert isinstance(allowed, list)
                allowed.append(v)
            else:
                current_peer[k] = v

    if not iface_private:
        raise ValueError("WireGuard [Interface] section is missing PrivateKey.")
    private_key = _validate_key(iface_private, "PrivateKey")
    addresses = _parse_addresses(iface_addresses)
    dns = _parse_dns(iface_dns)

    if not peers_raw:
        raise ValueError("WireGuard config has no [Peer] section.")
    peers: list[WireGuardPeer] = []
    for raw_peer in peers_raw:
        raw_pub = str(raw_peer.get("publickey", "")).strip()
        if not raw_pub:
            raise ValueError("WireGuard [Peer] section is missing PublicKey.")
        pub_key = _validate_key(raw_pub, "PublicKey")
        raw_ep = str(raw_peer.get("endpoint", "")).strip()
        if not raw_ep:
            raise ValueError("WireGuard [Peer] section is missing Endpoint.")
        ep_host, ep_port = _parse_endpoint(raw_ep)
        raw_psk = str(raw_peer.get("presharedkey", "")).strip()
        psk = _validate_key(raw_psk, "PresharedKey") if raw_psk else ""
        allowed_ips = _parse_allowed_ips(raw_peer["allowed"])  # type: ignore[arg-type]
        raw_keepalive = str(raw_peer.get("persistentkeepalive", "")).strip().casefold()
        keepalive = 0
        if raw_keepalive and raw_keepalive != "off":
            try:
                keepalive = int(raw_keepalive)
            except ValueError as error:
                raise ValueError("Invalid WireGuard PersistentKeepalive value.") from error
            if not 0 <= keepalive <= 65535:
                raise ValueError("WireGuard PersistentKeepalive must be between 0 and 65535.")
        peer_reserved = (
            _parse_reserved(str(raw_peer["reserved"])) if "reserved" in raw_peer else iface_reserved
        )
        peers.append(WireGuardPeer(
            public_key=pub_key,
            endpoint_host=ep_host,
            endpoint_port=ep_port,
            allowed_ips=allowed_ips,
            preshared_key=psk,
            persistent_keepalive=keepalive,
            reserved=peer_reserved,
        ))

    return WireGuardProfile(
        path=cfg_path.resolve(),
        private_key=private_key,
        addresses=addresses,
        dns=dns,
        mtu=iface_mtu,
        peers=tuple(peers),
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_singbox_wireguard_config(profile: WireGuardProfile, *, listen_port: int = WG_PROXY_PORT) -> dict:
    """Build a sing-box 1.14+ JSON config exposing the WireGuard tunnel as a SOCKS5 inbound."""
    tunnel_dns = next(
        (ip for ip in profile.dns if ipaddress.ip_address(ip).version == 4),
        profile.dns[0] if profile.dns else "1.1.1.1",
    )
    uses_domain_endpoint = any(not _is_ip_literal(peer.endpoint_host) for peer in profile.peers)

    dns_servers: list[dict[str, object]] = [{
        "type": "udp",
        "tag": "tunnel-dns",
        "server": tunnel_dns,
        "detour": "wg-ep",
    }]
    if uses_domain_endpoint:
        dns_servers.append({
            "type": "udp",
            "tag": "bootstrap-dns",
            "server": "1.1.1.1",
        })

    sing_peers = []
    for peer in profile.peers:
        entry: dict[str, object] = {
            "address": peer.endpoint_host,
            "port": peer.endpoint_port,
            "public_key": peer.public_key,
            "allowed_ips": list(peer.allowed_ips),
        }
        if peer.preshared_key:
            entry["pre_shared_key"] = peer.preshared_key
        if peer.persistent_keepalive > 0:
            entry["persistent_keepalive_interval"] = peer.persistent_keepalive
        if peer.reserved is not None:
            entry["reserved"] = list(peer.reserved)
        sing_peers.append(entry)

    endpoint: dict[str, object] = {
        "type": "wireguard",
        "tag": "wg-ep",
        "system": False,
        "mtu": profile.mtu,
        "address": list(profile.addresses),
        "private_key": profile.private_key,
        "peers": sing_peers,
    }
    if uses_domain_endpoint:
        endpoint["domain_resolver"] = "bootstrap-dns"

    return {
        "log": {"level": "warn", "disabled": False},
        "dns": {
            "servers": dns_servers,
            "final": "tunnel-dns",
            "strategy": "ipv4_only",
        },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": listen_port,
        }],
        "endpoints": [endpoint],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "final": "wg-ep",
            "default_domain_resolver": "tunnel-dns",
        },
    }


def wireguard_command(config_path: str | Path) -> str:
    """Format the internal command representation for a built-in WireGuard .conf launch."""
    return f"{WG_VIRTUAL_CMD} --config {shlex.quote(str(Path(config_path).expanduser()))}"


def extract_wireguard_config_path(command: str) -> str | None:
    """Return the .conf path if `command` targets VPN Dock's built-in WireGuard runner."""
    text = command.strip()
    if not text:
        return None
    try:
        tokens = shlex.split(text)
    except ValueError:
        return None
    if not tokens or os.path.basename(tokens[0]) != WG_VIRTUAL_CMD:
        return None
    if len(tokens) == 3 and tokens[1] == "--config" and tokens[2]:
        return tokens[2]
    if len(tokens) == 2 and tokens[1].startswith("--config="):
        value = tokens[1].partition("=")[2]
        return value or None
    if len(tokens) == 2 and not tokens[1].startswith("-"):
        return tokens[1]
    return None


def summarize_wireguard_profile(profile: WireGuardProfile) -> str:
    """Return a concise single-line summary for UI display."""
    peer = profile.peers[0]
    host = f"[{peer.endpoint_host}]" if ":" in peer.endpoint_host else peer.endpoint_host
    parts = [f"Endpoint {host}:{peer.endpoint_port}"]
    if profile.addresses:
        parts.append(f"Tunnel {profile.addresses[0]}")
    if profile.dns:
        parts.append(f"DNS {profile.dns[0]}")
    parts.append(f"MTU {profile.mtu}")
    return " · ".join(parts)
