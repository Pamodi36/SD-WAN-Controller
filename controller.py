"""Small SD-WAN controller.

The CPE-facing datastore calls use the RESTCONF JSON shape exposed by Clixon.
"""

from __future__ import annotations
from pathlib import Path
import os
import time

import http.server
import ipaddress
import json
import argparse
import logging
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict

LOGGER = logging.getLogger("sdwan-controller")


def _validate_relay_host(raw: str | None) -> str | None:
    value = (raw or "").strip()
    return str(ipaddress.IPv4Address(value)) if value else None


# Example: "wg-upl1-upl2:51821,wg-upl2-upl1:51822" -> {"wg-upl1-upl2": 51821, "wg-upl2-upl1": 51822}
def _parse_relay_ports(raw: str | None) -> dict[str, int]:
    ports: dict[str, int] = {}
    for item in (raw or "").split(","):
        if not item.strip():
            continue
        name, sep, port_str = item.strip().rpartition(":")
        port = int(port_str.strip()) if sep and name.strip() else 0
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid relay port mapping {item!r}; expected tunnel:port")
        ports[name.strip()] = port
    return ports

def _json_request(method: str, url: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()

    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Content-Type": "application/yang-data+json",
            "Accept": "application/yang-data+json",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            raw = response.read()

    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode(errors="replace")

        LOGGER.error(
            "HTTP %s for %s %s\nResponse body:\n%s",
            exc.code,
            method,
            url,
            error_body,
        )

        raise

    return json.loads(raw) if raw else {}

@dataclass
class CPE:
    id: str
    hostname: str
    management_ip: str
    url: str
    data: dict

class Controller:
    def __init__(
        self,
        clixon_port: int = 8383,
        relay_host: str | None = None,
        relay_ports: dict[str, int] | None = None,
    ):
        self.clixon_port = clixon_port
        self.relay_host = _validate_relay_host(relay_host)  # Public relay IPv4 (None disables relay)
        self.relay_ports = dict(relay_ports or {})  # Optional {tunnel_name: udp_port} relay overrides
        self.cpes: dict[str, CPE] = {}
        self.lock = threading.RLock()

        self.registry_file = Path(__file__).with_name("cpe_registry.json")
        self.registry = self._load_registry()
        self.cpe_health: dict[str, float] = {}

    def _load_registry(self) -> dict:
        if not self.registry_file.exists():
            LOGGER.info("No persistent CPE registry found; starting empty")
            return {}
    
        try:
            with self.registry_file.open("r", encoding="utf-8") as file:
                registry = json.load(file)
    
            LOGGER.info(
                "Loaded persistent CPE registry with %d entries",
                len(registry),
            )
            return registry
    
        except (OSError, json.JSONDecodeError) as exc:
            LOGGER.error("Failed to load CPE registry: %s", exc)
            return {}
    
    
    def _save_registry(self) -> None:
        temp_file = self.registry_file.with_suffix(".tmp")
    
        with temp_file.open("w", encoding="utf-8") as file:
            json.dump(self.registry, file, indent=2)
    
        os.replace(temp_file, self.registry_file)
    
    
    def _next_cpe_id(self) -> str:
        used_numbers = []
    
        for record in self.registry.values():
            cpe_id = record.get("cpe-id")
    
            if isinstance(cpe_id, str) and cpe_id.startswith("cpe-"):
                try:
                    used_numbers.append(int(cpe_id.removeprefix("cpe-")))
                except ValueError:
                    pass
    
        next_number = max(used_numbers, default=0) + 1
        return f"cpe-{next_number}"

    def _get_or_create_cpe_identity(
        self,
        hostname: str,
        management_ip: str,
    ) -> tuple[str, str]:
    
        existing = self.registry.get(hostname)
    
        if existing:
            cpe_id = existing["cpe-id"]
            lan_prefix = existing["lan-prefix"]
    
            # Management IP may change while identity stays the same.
            if existing.get("management-ip") != management_ip:
                existing["management-ip"] = management_ip
                self._save_registry()
    
            LOGGER.info(
                "Reusing persistent identity: hostname=%s cpe-id=%s lan-prefix=%s",
                hostname,
                cpe_id,
                lan_prefix,
            )
    
            return cpe_id, lan_prefix
    
        cpe_id = self._next_cpe_id()
        lan_prefix = self._lan_prefix(cpe_id)
    
        self.registry[hostname] = {
            "cpe-id": cpe_id,
            "management-ip": management_ip,
            "lan-prefix": lan_prefix,
        }
    
        self._save_registry()
    
        LOGGER.info(
            "Created persistent identity: hostname=%s cpe-id=%s lan-prefix=%s",
            hostname,
            cpe_id,
            lan_prefix,
        )
    
        return cpe_id, lan_prefix

    def _url(self, management_ip: str) -> str:
        return f"http://{management_ip}:{self.clixon_port}/restconf/data/sdwan-cpe:sdwan"

    def _get(self, url: str) -> dict:
        LOGGER.debug("GET %s", url)
        return _json_request("GET", url)

    def _patch(self, url: str, body: dict) -> None:
        LOGGER.debug("PATCH %s", url)
        _json_request("PATCH", url, body)

    def _state_url(self, management_ip: str) -> str:
        return f"{self._url(management_ip)}/state"

    @staticmethod
    def _sdwan(data: dict) -> dict:
        return data.get("sdwan-cpe:sdwan", data.get("sdwan", {}))

    # Return {wan_name: wan_link_state_dict} (ipv4-address, nat-type, public-ip, ...) for all WAN links on the CPE.
    def _wan_states(self, cpe: CPE) -> dict[str, dict]:
        data = self._get(self._state_url(cpe.management_ip))
        state = data.get("sdwan-cpe:state", data.get("state", {}))
        return {link["name"]: link for link in state.get("wan-link-state", []) if link.get("name")}

    @staticmethod
    def _is_public_ipv4(address: str | None) -> bool:
        try:
            return bool(address) and ipaddress.IPv4Address(address).is_global
        except ValueError:
            return False

    # Decide whether a tunnel must go through the relay (True) or connect directly (False).
    def _needs_relay(self, local_wan: dict, remote_wan: dict) -> bool:
        if not self.relay_host:  # Relay disabled -> direct
            return False
        if local_wan.get("nat-type") in ("none", "skipped") or remote_wan.get("nat-type") in ("none", "skipped"):  # No NAT or STUN skipped -> direct
            return False
        if self._is_public_ipv4(local_wan.get("ipv4-address")) or self._is_public_ipv4(remote_wan.get("ipv4-address")):  # Either side directly reachable on a public IP -> direct
            return False
        local_pub, remote_pub = local_wan.get("public-ip"), remote_wan.get("public-ip")
        # Both behind NAT with STUN public IPs: relay only if they egress through different NATs (missing IP -> direct fallback).
        return bool(local_pub and remote_pub and local_pub != remote_pub)

    # Pick the relay UDP port from relay_ports (by local or remote tunnel name); return None if an explicit map omits it, or fall back to remote local-port when relay_ports is empty.
    def _resolve_relay_port(self, local_tunnel: dict, remote_tunnel: dict) -> int | None:
        for name in (local_tunnel.get("name"), remote_tunnel.get("name")):
            if name in self.relay_ports:
                return self.relay_ports[name]
        if self.relay_ports:
            return None
        return int(remote_tunnel.get("local-port") or 51820)


    @staticmethod
    def _lan_prefix(cpe_id: str) -> str:
        return f"10.0.{int(cpe_id.removeprefix('cpe-'))}.0/24"


    def announce(self, payload: dict) -> None:
        hostname = payload.get("hostname")
        management_ip = payload.get("management-ip")
    
        if not isinstance(hostname, str) or not hostname:
            raise ValueError("hostname is required")
    
        try:
            ipaddress.ip_address(management_ip)
        except (TypeError, ValueError):
            raise ValueError("management-ip must be an IP address") from None
    
        with self.lock:
            LOGGER.info(
                "CPE announcement: hostname=%s management-ip=%s",
                hostname,
                management_ip,
            )
    
            url = self._url(management_ip)
    
            # Confirm that the CPE is reachable.
            data = self._get(url)
    
            # Persistent identity lookup/allocation.
            cpe_id, lan_network_string = self._get_or_create_cpe_identity(
                hostname,
                management_ip,
            )
    
            # Example:
            # 10.0.1.0/24
            lan_network = ipaddress.ip_network(lan_network_string)
    
            # ens7 gets 10.0.1.1/24
            lan_interface_ip = (
                f"{lan_network.network_address + 1}/"
                f"{lan_network.prefixlen}"
            )
    
            # DHCP range:
            # 10.0.1.100 - 10.0.1.200
            pool_start = str(lan_network.network_address + 100)
            pool_end = str(lan_network.network_address + 200)
    
            body = {
                "system": {
                    "local-cpe-id": cpe_id,
                },
                "interfaces": {
                    "lan": {
                        "lan-link": [
                            {
                                "name": "ens7",
                                "admin-enabled": True,
                                "ipv4-prefix": lan_interface_ip,
                                "dhcp-server": {
                                    "enabled": True,
                                    "pool-start": pool_start,
                                    "pool-end": pool_end,
                                    "dns-server": "8.8.8.8",
                                    "lease-time-seconds": 86400,
                                },
                            }
                        ]
                    }
                },
            }
    
            self._patch(
                url,
                {
                    "sdwan-cpe:sdwan": body
                },
            )
    
            # Read back final CPE configuration.
            data = self._get(url)
    
            self.cpes[cpe_id] = CPE(
                cpe_id,
                hostname,
                management_ip,
                url,
                data,
            )
    
            LOGGER.info(
                "Registered %s (%s), LAN=%s",
                cpe_id,
                hostname,
                lan_interface_ip,
            )
    
            incomplete = self._reconcile()

            if incomplete:
                threading.Thread(
                    target=self._retry_reconcile,
                    daemon=True
                ).start()

    def healthcheck(self, cpe_id: str, payload: dict) -> None:
        reachable = payload.get("reachable")

        if reachable is not True:
            raise ValueError("reachable must be true")

        with self.lock:

            known_cpe = any(
                record.get("cpe-id") == cpe_id
                for record in self.registry.values()
            )

            if not known_cpe:
                raise KeyError(f"Unknown CPE ID: {cpe_id}")

            if cpe_id not in self.cpes:

                record = next(
                    (
                        (hostname, item)
                        for hostname, item in self.registry.items()
                        if item.get("cpe-id") == cpe_id
                    ),
                    None
                )

                if record:
                    hostname, item = record
                    management_ip = item.get("management-ip")

                    if management_ip:
                        url = self._url(management_ip)

                        try:
                            data = self._get(url)

                            self.cpes[cpe_id] = CPE(
                                cpe_id,
                                hostname,
                                management_ip,
                                url,
                                data
                            )

                            LOGGER.info(
                                "Restored %s (%s) from persistent registry",
                                cpe_id,
                                hostname
                            )

                        except Exception as exc:
                            LOGGER.warning(
                                "Could not restore %s from persistent registry: %s",
                                cpe_id,
                                exc
                            )

            self.cpe_health[cpe_id] = time.time()

            LOGGER.info(
                "CPE heartbeat received: cpe-id=%s",
                cpe_id
            )

    def is_cpe_reachable(
        self,
        cpe_id: str,
        timeout_sec: int = 30
    ) -> bool:

        last_seen = self.cpe_health.get(cpe_id)

        if last_seen is None:
            return False
    
        return (
            time.time() - last_seen
            <= timeout_sec
        )

    def _reconcile(self) -> bool:
        incomplete = False
        for cpe in self.cpes.values():
            cpe.data = self._get(cpe.url)
        if len(self.cpes) < 2:
            return False
        LOGGER.info("Reconciling tunnels for %d CPEs", len(self.cpes))
        cpes = list(self.cpes.values())
        wan_states = {cpe.id: self._wan_states(cpe) for cpe in cpes}
        for local in cpes:
            local_data = self._sdwan(local.data)
            local_tunnels = local_data.get("overlay", {}).get("tunnel", [])
            for tunnel in local_tunnels:
                remote_id = tunnel.get("remote-cpe-id")
                remote_name = tunnel.get("remote-tunnel-name")
                if not remote_id or not remote_name:
                    LOGGER.warning("Skipping %s/%s: tunnel intent is incomplete", local.id, tunnel.get("name"))
                    continue
                remote = self.cpes.get(remote_id)
                if not remote:
                    LOGGER.info("Skipping %s/%s: intended peer %s is not registered", local.id, tunnel["name"], remote_id)
                    continue
                remote_tunnels = self._sdwan(remote.data).get("overlay", {}).get("tunnel", [])
                remote_tunnel = next((item for item in remote_tunnels if item.get("name") == remote_name), None)
                if not remote_tunnel:
                    LOGGER.warning("Skipping %s/%s: remote tunnel %s/%s was not found", local.id, tunnel["name"], remote_id, remote_name)
                    continue
                remote_bind = remote_tunnel.get("bind-wan-link")
                if not remote_bind:
                    LOGGER.warning("Skipping %s/%s: remote tunnel has no bind-wan-link", local.id, tunnel["name"])
                    continue
                remote_wan = wan_states[remote.id].get(remote_bind) or {}
                remote_ip = remote_wan.get("ipv4-address")
                if not remote_ip or not remote_tunnel.get("local-public-key") or not remote_tunnel.get("local-address"):
                    LOGGER.info("Peer data not ready for %s/%s; reconciliation will retry", local.id, tunnel["name"])
                    incomplete = True
                    continue
                local_bind = tunnel.get("bind-wan-link")
                local_wan = wan_states[local.id].get(local_bind) if local_bind else None
                use_relay = bool(local_wan) and self._needs_relay(local_wan, remote_wan)
                if use_relay:
                    peer_port = self._resolve_relay_port(tunnel, remote_tunnel)
                    if peer_port is None:
                        LOGGER.warning("Skipping %s/%s: no relay port configured", local.id, tunnel["name"])
                        continue
                    peer_address = self.relay_host
                else:
                    peer_address = remote_ip
                    peer_port = int(remote_tunnel.get("local-port") or 51820)
                remote_lan_links = self._sdwan(remote.data).get("interfaces", {}).get("lan", {}).get("lan-link", [])
                allowed_prefix = [remote_lan_links[0]["ipv4-prefix"]] if remote_lan_links and remote_lan_links[0].get("ipv4-prefix") else remote_tunnel.get("advertised-prefix", [])
                updated = dict(tunnel)
                updated.pop("local-public-key", None)
                updated["resolved-peer"] = {
                    "peer-address": peer_address,
                    "peer-port": peer_port,
                    "peer-public-key": remote_tunnel["local-public-key"],
                    "peer-local-address": remote_tunnel.get("local-address"),
                    "allowed-prefix": allowed_prefix,
                }
                self._patch(local.url, {"sdwan-cpe:sdwan": {"overlay": {"tunnel": [updated]}}})
                LOGGER.info("Configured %s/%s -> %s/%s (%s %s:%s)", local.id, tunnel["name"], remote.id, remote_tunnel["name"], "relay" if use_relay else "direct", peer_address, peer_port)
        for cpe in cpes:
            cpe.data = self._get(cpe.url)
        return incomplete

    def _retry_reconcile(self) -> None:
        for _ in range(5):
            time.sleep(1.0)
    
            try:
                with self.lock:
                    incomplete = self._reconcile()
    
                if not incomplete:
                    return
    
            except Exception as error:
                LOGGER.warning(
                    "Delayed tunnel reconciliation failed: %s",
                    error
                )
                return
    
        LOGGER.warning(
            "Tunnel reconciliation still incomplete after retries"
        )

    def snapshot(self) -> list[dict]:
        with self.lock:
            result = []
    
            for cpe in self.cpes.values():
                item = asdict(cpe)
    
                item["reachable"] = self.is_cpe_reachable(
                    cpe.id
                )
    
                result.append(item)
    
            return result


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/announce":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
            self.server.controller.announce(json.loads(self.rfile.read(size)))
        except (ValueError, KeyError, urllib.error.URLError, TimeoutError) as error:
            LOGGER.warning("Announcement failed: %s", error)
            self.send_error(400, str(error))
            return
        self.send_response(200)
        self.end_headers()

    def do_PUT(self):
        if not self.path.startswith("/healthcheck/"):
            self.send_error(404)
            return
    
        cpe_id = self.path.removeprefix("/healthcheck/")
    
        if not cpe_id:
            self.send_error(400, "cpe-id is required")
            return
    
        try:
            size = int(
                self.headers.get("Content-Length", 0)
            )
    
            payload = json.loads(
                self.rfile.read(size)
            )
    
            self.server.controller.healthcheck(
                cpe_id,
                payload
            )
    
        except KeyError as error:
            LOGGER.warning(
                "Healthcheck failed: %s",
                error
            )
            self.send_error(404, str(error))
            return
    
        except (ValueError, json.JSONDecodeError) as error:
            LOGGER.warning(
                "Healthcheck failed: %s",
                error
            )
            self.send_error(400, str(error))
            return
    
        self.send_response(200)
        self.send_header(
            "Content-Type",
            "application/json"
        )
    
        body = json.dumps({
            "status": "ok",
            "cpe-id": cpe_id
        }).encode()
    
        self.send_header(
            "Content-Length",
            str(len(body))
        )
    
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/cpes":
            self.send_error(404)
            return
        body = json.dumps(self.server.controller.snapshot()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

def serve(controller: Controller, host: str = "127.0.0.1", port: int = 9000):
    server = http.server.ThreadingHTTPServer((host, port), _Handler)
    server.controller = controller
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Dummy SD-WAN controller")
    parser.add_argument("--listen-ip", default="127.0.0.1", help="Controller bind address")
    parser.add_argument("--listen-port", type=int, default=9000, help="Controller HTTP port")
    parser.add_argument("--clixon-port", type=int, default=8383, help="RESTCONF port on each CPE")
    parser.add_argument("--relay-host", default=os.environ.get("SDWAN_RELAY_HOST"), help="Relay IPv4 for NAT-blocked tunnels")
    parser.add_argument("--relay-ports", default=os.environ.get("SDWAN_RELAY_PORTS", ""), help="Comma-separated tunnel:port relay mappings")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    args = parser.parse_args()
    logging.basicConfig(level=getattr(logging, args.log_level), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        relay_host = _validate_relay_host(args.relay_host)
        relay_ports = _parse_relay_ports(args.relay_ports)
    except ValueError as exc:
        parser.error(str(exc))
    LOGGER.info("Listening on %s:%d; CPE RESTCONF port=%d; relay=%s", args.listen_ip, args.listen_port, args.clixon_port, relay_host or "disabled")
    serve(Controller(args.clixon_port, relay_host, relay_ports), args.listen_ip, args.listen_port).serve_forever()
