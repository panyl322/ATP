"""家庭级 ATP 发现机制。

ATP 草案里的理想发现机制依赖 DNS SVCB。
但当前项目聚焦的是家庭级、小规模、无公网 DNS 的场景，
因此这里实现一个局域网可落地的替代方案：

1. 服务端启动一个轻量 UDP 发现服务；
2. 客户端通过广播发送 discover 请求；
3. 服务端回一份带能力、认证入口和 TLS 指纹的发现响应。

这不等于完整 DNS SVCB，但它保留了“先发现，再连接”的协议流程。
"""

from __future__ import annotations

import json
import socket
import threading
import time
from typing import Any, Callable

DISCOVERY_SERVICE = "_atp._tcp.local"
DISCOVERY_QUERY_TYPE = "atp_discover"
DISCOVERY_RESPONSE_TYPE = "atp_discovery_response"


def serve_discovery_forever(
    *,
    bind_host: str,
    udp_port: int,
    info_provider: Callable[[], dict[str, Any]],
    stop_event: threading.Event,
) -> None:
    """阻塞运行 UDP 发现服务，直到 `stop_event` 被置位。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_host, udp_port))
        sock.settimeout(0.5)
        while not stop_event.is_set():
            try:
                payload, address = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                query = json.loads(payload.decode("utf-8"))
            except Exception:
                continue
            if query.get("type") != DISCOVERY_QUERY_TYPE:
                continue
            if query.get("service") not in {None, "", DISCOVERY_SERVICE}:
                continue

            response = {
                "type": DISCOVERY_RESPONSE_TYPE,
                "service": DISCOVERY_SERVICE,
                "nonce": query.get("nonce"),
                "server": info_provider(),
                "timestamp": time.time(),
            }
            try:
                sock.sendto(
                    json.dumps(response, ensure_ascii=False).encode("utf-8"),
                    address,
                )
            except OSError:
                continue
    finally:
        sock.close()


def discover_servers(
    *,
    udp_port: int,
    timeout_seconds: float = 2.0,
    service: str = DISCOVERY_SERVICE,
) -> list[dict[str, Any]]:
    """通过 UDP 广播发现同一局域网内的 ATP 服务端。"""
    query = {
        "type": DISCOVERY_QUERY_TYPE,
        "service": service,
        "nonce": f"{time.time():.6f}",
    }
    deadline = time.time() + max(timeout_seconds, 0.2)
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)
        sock.bind(("0.0.0.0", 0))

        message = json.dumps(query, ensure_ascii=False).encode("utf-8")
        for target in ("255.255.255.255",):
            try:
                sock.sendto(message, (target, udp_port))
            except OSError:
                continue

        while time.time() < deadline:
            try:
                payload, address = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                response = json.loads(payload.decode("utf-8"))
            except Exception:
                continue
            if response.get("type") != DISCOVERY_RESPONSE_TYPE:
                continue
            if response.get("nonce") != query["nonce"]:
                continue
            key = (address[0], address[1])
            if key in seen:
                continue
            seen.add(key)
            results.append(response)
    finally:
        sock.close()

    return results
