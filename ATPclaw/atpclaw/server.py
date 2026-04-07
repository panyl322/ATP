"""ATPClaw 服务端。"""

from __future__ import annotations

import json
import secrets
import ssl
import sys
import threading
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

if __package__ in {None, ""}:
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))

    from atpclaw.config import project_root, read_json, resolve_path
    from atpclaw.crypto_utils import build_atk_record, certificate_fingerprint_sha256, sign_payload
    from atpclaw.deploy import approve_pairing_registration, build_remote_pairing_bundle, get_or_refresh_rolling_pairing, initialize_server_environment, refresh_server_public_host
    from atpclaw.discovery import DISCOVERY_SERVICE, serve_discovery_forever
    from atpclaw.models import ATPEnvelope
    from atpclaw.provider import ProviderError, build_provider
    from atpclaw.security import SecurityManager
    from atpclaw.windows import get_current_user_sid, get_primary_ip, get_windows_version
else:
    from .config import project_root, read_json, resolve_path
    from .crypto_utils import build_atk_record, certificate_fingerprint_sha256, sign_payload
    from .deploy import approve_pairing_registration, build_remote_pairing_bundle, get_or_refresh_rolling_pairing, initialize_server_environment, refresh_server_public_host
    from .discovery import DISCOVERY_SERVICE, serve_discovery_forever
    from .models import ATPEnvelope
    from .provider import ProviderError, build_provider
    from .security import SecurityManager
    from .windows import get_current_user_sid, get_primary_ip, get_windows_version

DEFAULT_RUNTIME_ROOT = project_root() / "runtime_qwen"
DEFAULT_SERVER_CONFIG = DEFAULT_RUNTIME_ROOT / "server" / "server.json"
FIXED_SERVER_INIT = {
    "root": DEFAULT_RUNTIME_ROOT,
    "bind_host": "0.0.0.0",
    "public_host": "auto",
    "port": 7443,
    "provider_type": "qwen_bailian",
}
SEPARATOR = "=" * 72
INTERACTIVE_SERVER: "ATPServer | None" = None
INTERACTIVE_SERVER_THREAD: threading.Thread | None = None


class ATPHTTPServer(ThreadingHTTPServer):
    """带线程复用能力的 HTTPS 服务容器。"""
    daemon_threads = True
    allow_reuse_address = True


class ATPServer:
    """ATPClaw 服务端核心。

    这个类同时承担四件事情：
    - 提供 ATP 标准化 HTTP 入口
    - 管理 request/response、message、event 三类交互
    - 在服务端统一调用第三方模型提供者
    - 结合白名单、验签、防重放和限流做家庭级恶意环境防护
    """

    POST_MESSAGE_ENDPOINTS = {"/api/v1/atp", "/.well-known/atp/v1/message"}
    BOOTSTRAP_TEMPLATE_ENDPOINTS = {
        "/api/v1/bootstrap/template",
        "/.well-known/atp/v1/bootstrap/template",
    }
    BOOTSTRAP_REGISTER_ENDPOINTS = {
        "/api/v1/bootstrap/register",
        "/.well-known/atp/v1/bootstrap/register",
    }

    def __init__(self, config_path: Path) -> None:
        """根据固定服务端配置初始化运行时状态。"""
        self.config_path = config_path.resolve()
        refresh_server_public_host(self.config_path)
        self.config = read_json(self.config_path, {})
        if not self.config:
            raise FileNotFoundError(f"未找到服务端配置: {self.config_path}")
        self.host = self.config.get("host", "127.0.0.1")
        self.port = int(self.config.get("port", 7443))
        self.domain = self.config.get("domain", "home-atp.local")
        self.public_host = self.config.get("public_host") or self.host
        self.base_url = f"https://{self.public_host}:{self.port}"
        self.agent_id = self.config["agent_id"]
        self.sender_sid = self.config.get("sender_sid") or get_current_user_sid()
        self.private_key_path = resolve_path(self.config_path.parent, self.config["private_key_file"])
        self.public_key_path = resolve_path(self.config_path.parent, self.config["public_key_file"])
        self.tls_cert_path = resolve_path(self.config_path.parent, self.config["tls"]["cert_file"])
        self.tls_key_path = resolve_path(self.config_path.parent, self.config["tls"]["key_file"])
        self.discovery_config = self.config.get("discovery", {})
        self.auth_config = self.config.get("auth", {})
        self.capabilities = list(self.config.get("capabilities", ["message", "request-response", "event-subscription", "https", "json", "ed25519"]))
        self.provider = build_provider(self.config.get("provider", {}))
        self.security = SecurityManager(self.config_path, self.config.get("security", {}))
        self.event_queues: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        self.mailboxes: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        self.subscriptions: dict[str, dict[str, str]] = defaultdict(dict)
        self.lock = threading.RLock()
        self.discovery_stop_event = threading.Event()
        self.discovery_thread: threading.Thread | None = None
        self.httpd = self._build_http_server()

    def _build_http_server(self) -> ATPHTTPServer:
        """创建真正对外监听的 HTTPS 服务器。"""
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                server_ref.handle_http_post(self)

            def do_GET(self) -> None:  # noqa: N802
                server_ref.handle_http_get(self)

            def log_message(self, format: str, *args: Any) -> None:
                return

        httpd = ATPHTTPServer((self.host, self.port), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        except ValueError:
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        if hasattr(context, "set_ciphersuites"):
            try:
                context.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
            except ssl.SSLError:
                pass
        context.load_cert_chain(certfile=str(self.tls_cert_path), keyfile=str(self.tls_key_path))
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    def serve_forever(self) -> None:
        """阻塞启动服务端，并同时启动 UDP 发现服务。"""
        self._start_discovery_service()
        print(f"ATPClaw server listening on {self.base_url}/.well-known/atp/v1/message")
        self.httpd.serve_forever()

    def start_in_thread(self) -> threading.Thread:
        """以后台线程方式启动服务端，便于交互菜单继续使用。"""
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread

    def shutdown(self) -> None:
        """停止 UDP 发现服务与 HTTPS 主服务。"""
        self._stop_discovery_service()
        self.httpd.shutdown()
        self.httpd.server_close()

    def _start_discovery_service(self) -> None:
        """启动家庭级 UDP 广播发现服务。"""
        if self.discovery_thread and self.discovery_thread.is_alive():
            return
        self.discovery_stop_event.clear()
        self.discovery_thread = threading.Thread(
            target=serve_discovery_forever,
            kwargs={
                "bind_host": "0.0.0.0" if self.host == "0.0.0.0" else self.host,
                "udp_port": int(self.discovery_config.get("udp_port", 7444)),
                "info_provider": self._discovery_payload,
                "stop_event": self.discovery_stop_event,
            },
            daemon=True,
        )
        self.discovery_thread.start()

    def _stop_discovery_service(self) -> None:
        """停止 UDP 发现线程。"""
        self.discovery_stop_event.set()
        self.discovery_thread = None

    def handle_http_get(self, handler: BaseHTTPRequestHandler) -> None:
        """处理公开的发现、能力、健康和认证材料查询接口。"""
        source_id = self._resolve_source_id(handler)
        begin_result = self.security.begin_connection(source_id)
        if not begin_result.ok:
            self._write_json(handler, begin_result.status_code, {"accepted": False, "reason": begin_result.reason})
            return
        try:
            path = urlparse(handler.path).path
            if path == "/.well-known/atp/v1/health":
                self._write_json(handler, 200, {"accepted": True, "health": self._health_payload()})
            elif path == "/.well-known/atp/v1/capabilities":
                self._write_json(handler, 200, {"accepted": True, "capabilities": self._capabilities_payload()})
            elif path == "/.well-known/atp/v1/discovery":
                self._write_json(handler, 200, {"accepted": True, "discovery": self._discovery_payload()})
            elif path == "/.well-known/atp/v1/ats":
                self._write_json(handler, 200, {"accepted": True, "ats": self._ats_payload()})
            elif path == "/.well-known/atp/v1/atk/default":
                self._write_json(handler, 200, {"accepted": True, "atk": self._atk_payload()})
            else:
                self._write_json(handler, 404, {"accepted": False, "reason": "unknown endpoint"})
        finally:
            self.security.end_connection(source_id)

    def handle_http_post(self, handler: BaseHTTPRequestHandler) -> None:
        """处理 ATP 消息入口和 bootstrap 接口。"""
        source_id = self._resolve_source_id(handler)
        begin_result = self.security.begin_connection(source_id)
        if not begin_result.ok:
            self._write_json(handler, begin_result.status_code, {"accepted": False, "reason": begin_result.reason})
            return
        try:
            path = urlparse(handler.path).path
            if path in self.BOOTSTRAP_TEMPLATE_ENDPOINTS | self.BOOTSTRAP_REGISTER_ENDPOINTS:
                bootstrap_result = self.security.begin_bootstrap(source_id)
                if not bootstrap_result.ok:
                    self._write_json(handler, bootstrap_result.status_code, {"accepted": False, "reason": bootstrap_result.reason})
                    return
                body = self._read_json_body(handler)
                if not isinstance(body, dict):
                    self._write_json(handler, 400, {"accepted": False, "reason": "bootstrap 请求体必须是 JSON 对象"})
                    return
                status_code, response = self.handle_bootstrap_request(path, body, source_id)
                self._write_json(handler, status_code, response)
                return
            if path not in self.POST_MESSAGE_ENDPOINTS:
                self._write_json(handler, 404, {"accepted": False, "reason": "unknown endpoint"})
                return
            body = self._read_json_body(handler)
            if not isinstance(body, dict):
                self._write_json(handler, 400, {"accepted": False, "reason": "消息体必须是 JSON 对象"})
                return
            envelope = ATPEnvelope.from_dict(body)
            status_code, response = self.handle_envelope(envelope, source_id)
            self._write_json(handler, status_code, response)
        except ValueError as error:
            self._write_json(handler, 400, {"accepted": False, "reason": str(error)})
        finally:
            self.security.end_connection(source_id)

    def handle_bootstrap_request(self, path: str, body: dict[str, Any], source_id: str) -> tuple[int, dict[str, Any]]:
        """处理首次接入阶段的模板下发与自动注册。

        这里是“发现到服务器之后、正式进入白名单之前”的唯一入口，
        因此会额外叠加 bootstrap 频控和 bootstrap token 校验。
        """
        pairing_code = str(body.get("pairing_code", "")).strip().upper()
        if not pairing_code:
            self.security.record_bootstrap_result(source_id, ok=False, reason="缺少 pairing_code")
            return 400, {"accepted": False, "reason": "缺少 pairing_code", "source": source_id}
        try:
            if path in self.BOOTSTRAP_TEMPLATE_ENDPOINTS:
                bundle = build_remote_pairing_bundle(
                    server_config_path=self.config_path,
                    pairing_code=pairing_code,
                    client_name=str(body.get("client_name", "")).strip() or None,
                    source_id=source_id,
                )
                self.security.record_bootstrap_result(source_id, ok=True)
                return 200, {"accepted": True, "bundle": bundle, "source": source_id}
            registration = body.get("registration")
            if not isinstance(registration, dict):
                raise ValueError("registration 格式无效")
            result = approve_pairing_registration(
                server_config_path=self.config_path,
                pairing_code=pairing_code,
                registration=registration,
                bootstrap_token=str(body.get("bootstrap_token", "")),
                source_id=source_id,
            )
            self.security.record_bootstrap_result(source_id, ok=True)
            return 200, {"accepted": True, "result": result, "source": source_id}
        except Exception as error:
            self.security.record_bootstrap_result(source_id, ok=False, reason=str(error))
            return 400, {"accepted": False, "reason": str(error), "source": source_id}

    def handle_envelope(self, envelope: ATPEnvelope, source_id: str) -> tuple[int, dict[str, Any]]:
        """处理通过 ATP 消息入口收到的正式消息。"""
        decision = self.security.validate_request(envelope, source_id)
        if not decision.ok:
            return decision.status_code, self._make_response(envelope.action, envelope.message_id, envelope.sender, {"accepted": False, "reason": decision.reason, "source": source_id})
        try:
            if envelope.kind == "message":
                result = self._route_async_message(envelope, source_id)
                return 202, self._make_response("message.accepted", envelope.message_id, envelope.sender, {"accepted": True, "result": result})
            if envelope.kind == "event":
                return 403, self._make_response(envelope.action, envelope.message_id, envelope.sender, {"accepted": False, "reason": "客户端不能直接发布 event"})
            result = self._dispatch_request_action(envelope, source_id)
            return 200, self._make_response(envelope.action, envelope.message_id, envelope.sender, {"accepted": True, "result": result})
        except ProviderError as error:
            return 502, self._make_response(envelope.action, envelope.message_id, envelope.sender, {"accepted": False, "reason": str(error)})
        except Exception as error:
            return 500, self._make_response(envelope.action, envelope.message_id, envelope.sender, {"accepted": False, "reason": f"server error: {error}"})

    def _dispatch_request_action(self, envelope: ATPEnvelope, source_id: str) -> dict[str, Any]:
        if envelope.action == "system_info":
            return {
                "server_agent_id": self.agent_id,
                "server_sid": self.sender_sid,
                "source": source_id,
                "windows": get_windows_version(),
                "security": self.security.status_snapshot(),
                "discovery": self._discovery_payload(),
                "auth": {"ats_url": f"{self.base_url}{self.auth_config.get('ats_path', '/.well-known/atp/v1/ats')}", "atk_url": f"{self.base_url}{self.auth_config.get('atk_path', '/.well-known/atp/v1/atk/default')}"},
            }
        if envelope.action == "model_infer":
            return self.provider.infer(
                prompt=str(envelope.payload.get("prompt", "")).strip(),
                system_prompt=str(envelope.payload.get("system_prompt", "")).strip(),
                metadata={"agent_id": envelope.sender, "source": source_id, "transport": "https+ed25519"},
            )
        if envelope.action == "message.send":
            routed = ATPEnvelope.create(
                kind="message",
                action="message.send",
                sender=envelope.sender,
                sender_sid=envelope.sender_sid,
                recipient=str(envelope.payload.get("to", "")).strip() or envelope.recipient,
                payload=dict(envelope.payload.get("body", envelope.payload)),
            )
            routed.signature = envelope.signature
            routed.timestamp = envelope.timestamp
            routed.nonce = envelope.nonce
            routed.message_id = envelope.message_id
            return self._route_async_message(routed, source_id)
        if envelope.action == "message.poll":
            items = self._drain_queue(self.mailboxes[envelope.sender], int(envelope.payload.get("limit", 10)))
            return {"messages": items, "count": len(items)}
        if envelope.action == "event.subscribe":
            event_name = str(envelope.payload.get("event", "server.status")).strip() or "server.status"
            subscription_id = str(envelope.payload.get("subscription_id", "")).strip() or f"sub-{secrets.token_hex(6)}"
            with self.lock:
                self.subscriptions[event_name][envelope.sender] = subscription_id
            self.publish_event(event_name, {"event": event_name, "snapshot": self.security.status_snapshot(), "server": self.agent_id}, [envelope.sender], subscription_id)
            return {"subscribed": True, "event": event_name, "subscription_id": subscription_id}
        if envelope.action == "event.poll":
            items = self._drain_queue(self.event_queues[envelope.sender], int(envelope.payload.get("limit", 10)))
            return {"events": items, "count": len(items)}
        if envelope.action == "server.status":
            return self.security.status_snapshot()
        raise ValueError(f"不支持的 action: {envelope.action}")

    def _route_async_message(self, envelope: ATPEnvelope, source_id: str) -> dict[str, Any]:
        recipient = (envelope.recipient or "").strip()
        if not recipient:
            raise ValueError("异步消息缺少目标 Agent")
        allowed = set(self.security.whitelist.get("agents", {}).keys()) | {self.agent_id}
        if recipient not in allowed:
            raise ValueError("目标 Agent 不存在或未注册")
        with self.lock:
            self.mailboxes[recipient].append({"validated_by_server": True, "source": source_id, "message": envelope.to_dict()})
            mailbox_size = len(self.mailboxes[recipient])
        return {"queued": True, "recipient": recipient, "mailbox_size": mailbox_size}

    def publish_event(self, event_name: str, payload: dict[str, Any], targets: list[str] | None = None, subscription_id: str | None = None) -> None:
        with self.lock:
            receivers = targets or sorted(self.subscriptions.get(event_name, {}).keys())
            for agent_id in receivers:
                event_envelope = ATPEnvelope.create(
                    kind="event",
                    action=event_name,
                    sender=self.agent_id,
                    sender_sid=self.sender_sid,
                    recipient=agent_id,
                    payload=payload,
                    subscription_id=subscription_id or self.subscriptions.get(event_name, {}).get(agent_id),
                )
                event_envelope.signature = sign_payload(event_envelope.unsigned_dict(), self.private_key_path, key_id=self.auth_config.get("atk_key_id", "default.atk._atp.home-atp.local"))
                self.event_queues[agent_id].append(event_envelope.to_dict())

    def _drain_queue(self, queue: deque[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        with self.lock:
            while queue and len(items) < limit:
                items.append(queue.popleft())
        return items

    def _make_response(self, action: str, correlation_id: str, recipient: str | None, payload: dict[str, Any]) -> dict[str, Any]:
        envelope = ATPEnvelope.create(
            kind="response",
            action=action,
            sender=self.agent_id,
            sender_sid=self.sender_sid,
            recipient=recipient,
            payload=payload,
            correlation_id=correlation_id,
        )
        envelope.signature = sign_payload(envelope.unsigned_dict(), self.private_key_path, key_id=self.auth_config.get("atk_key_id", "default.atk._atp.home-atp.local"))
        return envelope.to_dict()

    def _capabilities_payload(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "domain": self.domain,
            "message_endpoint": f"{self.base_url}/.well-known/atp/v1/message",
            "health_endpoint": f"{self.base_url}/.well-known/atp/v1/health",
            "supported_interactions": ["message", "request-response", "event-subscription"],
            "capabilities": self.capabilities,
            "transport": {"https": True, "default_port": self.port, "tls_min_version": "1.3-preferred"},
            "encoding": ["json"],
        }

    def _discovery_payload(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "domain": self.domain,
            "base_url": self.base_url,
            "record_name": self.discovery_config.get("record_name", "_atp.home-atp.local"),
            "service": self.discovery_config.get("service", DISCOVERY_SERVICE),
            "udp_port": int(self.discovery_config.get("udp_port", 7444)),
            "svcb_like": {"priority": 1, "target": self.public_host, "port": self.port, "alpn": "h2", "atp_capabilities": "message,request,event"},
            "message_endpoint": f"{self.base_url}/.well-known/atp/v1/message",
            "capabilities_endpoint": f"{self.base_url}/.well-known/atp/v1/capabilities",
            "ats_url": f"{self.base_url}{self.auth_config.get('ats_path', '/.well-known/atp/v1/ats')}",
            "atk_url": f"{self.base_url}{self.auth_config.get('atk_path', '/.well-known/atp/v1/atk/default')}",
            "certificate_fingerprint_sha256": certificate_fingerprint_sha256(self.tls_cert_path),
        }

    def _ats_payload(self) -> dict[str, Any]:
        security = self.config.get("security", {})
        return {
            "record_name": f"ats._atp.{self.domain}",
            "record": f"v=atp1 mode=home-local allow=registered-agent max-connects={security.get('max_connects_per_minute', 20)} signature=required sid=per-agent",
            "policy": {
                "mode": "home-local",
                "requires_registered_agent": True,
                "requires_signature": True,
                "requires_sid_binding": True,
                "max_connects_per_minute": int(security.get("max_connects_per_minute", 20)),
                "max_parallel_per_source": int(security.get("max_parallel_per_source", 5)),
            },
        }

    def _atk_payload(self) -> dict[str, Any]:
        return build_atk_record(self.public_key_path, self.auth_config.get("atk_key_id", "default.atk._atp.home-atp.local"))

    def _health_payload(self) -> dict[str, Any]:
        return {"status": "ok", "agent_id": self.agent_id, "base_url": self.base_url, "security": self.security.status_snapshot()}

    def _read_json_body(self, handler: BaseHTTPRequestHandler) -> dict[str, Any] | list[Any]:
        length = int(handler.headers.get("Content-Length", "0"))
        raw = handler.rfile.read(length)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as error:
            raise ValueError(f"invalid json payload: {error}") from error

    def _resolve_source_id(self, handler: BaseHTTPRequestHandler) -> str:
        remote_ip = handler.client_address[0]
        simulated = handler.headers.get("X-ATP-Simulated-IP")
        if remote_ip == "127.0.0.1" and simulated:
            try:
                ip = ip_address(simulated)
                if ip.version == 4 and ip.is_private:
                    return simulated
            except ValueError:
                pass
        return remote_ip

    def _write_json(self, handler: BaseHTTPRequestHandler, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        handler.send_response(status_code)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


def _print_title(title: str) -> None:
    print()
    print(SEPARATOR)
    print(title)
    print(SEPARATOR)


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _prompt_text(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default not in (None, "") else ""
    value = input(f"{label}{suffix}: ").strip()
    return value or (default or "")


def _prompt_server_config_path() -> Path:
    return DEFAULT_SERVER_CONFIG.expanduser().resolve()


def _refresh_server_network_identity_if_needed(config_path: Path) -> dict[str, Any] | None:
    """如果服务端使用自动地址模式，就在进入主流程前刷新当前 IP。"""
    if not config_path.exists():
        return None
    try:
        return refresh_server_public_host(config_path)
    except Exception:
        return None


def _print_server_config_summary(config_path: Path) -> None:
    _refresh_server_network_identity_if_needed(config_path)
    """把当前固定服务端配置整理成适合人工查看的摘要。"""
    config = read_json(config_path, {})
    if not config:
        print(f"未找到配置文件: {config_path}")
        return
    provider = config.get("provider", {})
    discovery = config.get("discovery", {})
    auth = config.get("auth", {})
    base_url = f"https://{config.get('public_host', '未设置')}:{config.get('port', 7443)}"
    print(f"配置文件: {config_path}")
    print(f"本机首选 IPv4: {get_primary_ip()}")
    print(f"监听地址: {config.get('host', '0.0.0.0')}:{config.get('port', 7443)}")
    print(f"客户端访问地址: {config.get('public_host', '未设置')}")
    print(f"标准消息入口: {base_url}/.well-known/atp/v1/message")
    print(f"能力入口: {base_url}/.well-known/atp/v1/capabilities")
    print(f"发现入口: {base_url}{discovery.get('path', '/.well-known/atp/v1/discovery')}")
    print(f"ATS 材料入口: {base_url}{auth.get('ats_path', '/.well-known/atp/v1/ats')}")
    print(f"ATK 材料入口: {base_url}{auth.get('atk_path', '/.well-known/atp/v1/atk/default')}")
    print(f"UDP 发现端口: {discovery.get('udp_port', 7444)}")
    print(f"模型后端: {provider.get('type', 'unknown')} / {provider.get('model', 'unknown')}")
    try:
        rolling = get_or_refresh_rolling_pairing(config_path)
        print(f"当前接入码: {rolling['pairing_code']}")
        print(f"接入码有效至: {rolling['expires_at']}")
    except Exception:
        pass


def initialize_server_interactively() -> None:
    """使用写死的默认参数初始化服务端环境。"""
    _print_title("服务端初始化")
    result = initialize_server_environment(
        root=Path(FIXED_SERVER_INIT["root"]).expanduser().resolve(),
        bind_host=str(FIXED_SERVER_INIT["bind_host"]),
        public_host=str(FIXED_SERVER_INIT["public_host"]),
        port=int(FIXED_SERVER_INIT["port"]),
        provider_type=str(FIXED_SERVER_INIT["provider_type"]),
        force_tls_regeneration=not DEFAULT_SERVER_CONFIG.exists(),
    )
    _print_json(result)


def start_server_interactively() -> None:
    """以前台阻塞方式启动服务端。

    当前主菜单主要使用后台启动，但保留这个函数有利于调试时单独观察输出。
    """
    _print_title("启动服务端")
    config_path = _prompt_server_config_path()
    if not config_path.exists():
        print("还没有找到服务端配置，请先执行“初始化服务端环境”。")
        return
    _refresh_server_network_identity_if_needed(config_path)
    _print_server_config_summary(config_path)
    server: ATPServer | None = None
    try:
        server = ATPServer(config_path)
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务端已停止。")
    finally:
        if server is not None:
            server.shutdown()


def _background_server_running() -> bool:
    """判断当前菜单进程里是否已经有后台服务端在线。"""
    return INTERACTIVE_SERVER is not None and INTERACTIVE_SERVER_THREAD is not None and INTERACTIVE_SERVER_THREAD.is_alive()


def _start_server_in_background_interactively() -> None:
    """在当前交互菜单进程中以后台线程方式启动服务端。"""
    global INTERACTIVE_SERVER, INTERACTIVE_SERVER_THREAD
    _print_title("启动服务端")
    config_path = _prompt_server_config_path()
    if not config_path.exists():
        print("还没有找到服务端配置，请先执行“初始化服务端环境”。")
        return
    if _background_server_running():
        print("服务端已经在后台运行。")
        return
    _refresh_server_network_identity_if_needed(config_path)
    _print_server_config_summary(config_path)
    INTERACTIVE_SERVER = ATPServer(config_path)
    INTERACTIVE_SERVER_THREAD = INTERACTIVE_SERVER.start_in_thread()
    print("服务端已经在后台启动。")


def _stop_background_server() -> None:
    """停止当前菜单进程里托管的后台服务端。"""
    global INTERACTIVE_SERVER, INTERACTIVE_SERVER_THREAD
    if INTERACTIVE_SERVER is not None:
        INTERACTIVE_SERVER.shutdown()
    INTERACTIVE_SERVER = None
    INTERACTIVE_SERVER_THREAD = None


def show_server_summary() -> None:
    """查看当前固定服务端配置摘要。"""
    _print_title("当前服务端配置")
    _print_server_config_summary(DEFAULT_SERVER_CONFIG)


def run_interactive_menu() -> int:
    """服务端主菜单。

    当前版本把服务端操作压缩成三件最常用的事情：
    - 初始化环境
    - 启动后台服务
    - 查看当前配置
    """
    while True:
        _print_title("ATPClaw 服务端控制台")
        if DEFAULT_SERVER_CONFIG.exists():
            _refresh_server_network_identity_if_needed(DEFAULT_SERVER_CONFIG)
            config = read_json(DEFAULT_SERVER_CONFIG, {})
            provider = config.get("provider", {})
            print(f"默认配置: {DEFAULT_SERVER_CONFIG}")
            print(f"当前地址: {config.get('public_host', '未设置')}:{config.get('port', 7443)}")
            print(f"当前模型: {provider.get('type', 'unknown')} / {provider.get('model', 'unknown')}")
            print(f"服务状态: {'后台运行中' if _background_server_running() else '未启动'}")
            rolling = get_or_refresh_rolling_pairing(DEFAULT_SERVER_CONFIG)
            print(f"当前接入码: {rolling['pairing_code']}")
            print(f"接入码有效至: {rolling['expires_at']}")
        else:
            print("当前还没有检测到默认服务端配置，建议先执行“1. 初始化服务端环境”。")
        print()
        print("1. 初始化服务端环境")
        print("2. 启动服务端（后台）")
        print("3. 查看当前配置")
        print("0. 退出")
        default_choice = "1" if not DEFAULT_SERVER_CONFIG.exists() else ("3" if _background_server_running() else "2")
        choice = _prompt_text("请选择操作编号", default_choice)
        try:
            if choice == "1":
                initialize_server_interactively()
            elif choice == "2":
                _start_server_in_background_interactively()
            elif choice == "3":
                show_server_summary()
            elif choice == "0":
                if _background_server_running():
                    print("正在停止后台服务端，请稍候。")
                    _stop_background_server()
                return 0
            else:
                print("请输入 0 到 3 之间的编号。")
        except Exception as error:
            print(f"操作失败: {error}")


def main(argv: list[str] | None = None) -> int:
    """统一入口。

    当前实际使用方式是直接运行 `server.py` 进入菜单。
    下面保留的参数分支主要用于兼容旧测试习惯。
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return run_interactive_menu()
    command = argv[0].lower()
    if command in {"serve", "run", "start"}:
        start_server_interactively()
        return 0
    if command in {"init", "setup"}:
        initialize_server_interactively()
        return 0
    if command in {"status", "summary"}:
        show_server_summary()
        return 0
    print(f"不支持的参数: {command}")
    print("可用参数: serve / init / status")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
