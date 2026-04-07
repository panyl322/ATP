"""ATPClaw 客户端主程序。

这个文件面向“真实客户端设备直接运行”的场景，目标是让不熟悉命令行的用户也能完成：

1. 首次远程配对
2. 基础 request/response 测试
3. 第三方大模型调用
4. ATP 三类交互与恶意环境验证

当前客户端已经固定为“远程配对模式”：
- 不再走离线模板拷贝流程
- 不再询问服务器配置文件路径
- 不再询问输出目录
- 首次初始化时只需要输入一次 6 位接入码
- 后续请求会自动尝试重新发现服务器当前地址
"""

from __future__ import annotations

import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

if __package__ in {None, ""}:
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))

    from atpclaw.config import project_root, read_json, resolve_path, write_json
    from atpclaw.crypto_utils import sign_payload, verify_payload
    from atpclaw.deploy import initialize_client_from_pairing_bundle
    from atpclaw.discovery import discover_servers
    from atpclaw.models import ATPEnvelope
    from atpclaw.windows import get_current_user_sid, get_device_name
else:
    from .config import project_root, read_json, resolve_path, write_json
    from .crypto_utils import sign_payload, verify_payload
    from .deploy import initialize_client_from_pairing_bundle
    from .discovery import discover_servers
    from .models import ATPEnvelope
    from .windows import get_current_user_sid, get_device_name

DEFAULT_CLIENT_RUNTIME = project_root() / "client-runtime"
DEFAULT_CLIENT_CONFIG = DEFAULT_CLIENT_RUNTIME / "client.json"
DEFAULT_REMOTE_SERVER_BASE = "https://210.41.99.221:7443"
DEFAULT_DISCOVERY_UDP_PORT = 7444
DEFAULT_SERVER_AGENT = "server@home-atp.local"
SEPARATOR = "=" * 72


def _normalize_server_base_url(raw: str) -> str:
    """把发现结果或兜底地址规范成 `https://host:port` 格式。"""
    normalized = raw.strip()
    if not normalized:
        raise ValueError("服务器地址不能为空。")
    if "://" not in normalized:
        normalized = f"https://{normalized}"
    parsed = urlparse(normalized)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path
    if not netloc:
        raise ValueError("服务器地址格式无效。")
    if ":" not in netloc:
        netloc = f"{netloc}:7443"
    return f"{scheme}://{netloc}"


def _build_server_urls(base_url: str) -> dict[str, str]:
    """根据基地址生成整套 ATP 接口地址。"""
    normalized = _normalize_server_base_url(base_url)
    return {
        "server_base_url": normalized,
        "server_endpoint": f"{normalized}/.well-known/atp/v1/message",
        "discovery_endpoint": f"{normalized}/.well-known/atp/v1/discovery",
        "capabilities_endpoint": f"{normalized}/.well-known/atp/v1/capabilities",
        "ats_url": f"{normalized}/.well-known/atp/v1/ats",
        "atk_url": f"{normalized}/.well-known/atp/v1/atk/default",
    }


def _discover_server_base_url(
    *,
    udp_port: int = DEFAULT_DISCOVERY_UDP_PORT,
    fallback_base_url: str = DEFAULT_REMOTE_SERVER_BASE,
) -> str:
    """优先使用 UDP 广播发现服务端，失败时退回固定地址。"""
    results = discover_servers(udp_port=udp_port, timeout_seconds=1.5)
    if not results:
        return _normalize_server_base_url(fallback_base_url)

    candidates: list[str] = []
    for item in results:
        server = item.get("server") or {}
        base_url = str(server.get("base_url", "")).strip()
        if base_url:
            candidates.append(base_url)

    return _normalize_server_base_url(candidates[0] if candidates else fallback_base_url)


def _build_ssl_context(cafile: Path, *, legacy_tls12: bool = False) -> ssl.SSLContext:
    """构造客户端 HTTPS 上下文。

    这里显式关闭主机名校验，原因是当前项目使用的是客户端本地保存的服务端自签证书
    来做固定信任，而不是依赖一个长期稳定的 DNS 名称。这样服务器 IP 变动后，只要证书
    没换，客户端仍然可以继续连上同一个服务端。
    """
    context = ssl.create_default_context(cafile=str(cafile))
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if legacy_tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        except ValueError:
            context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class ATPClient:
    """客户端通信封装。"""

    def __init__(self, config_path: Path) -> None:
        self.config_path = config_path.resolve()
        self.config = read_json(self.config_path, {})
        if not self.config:
            raise FileNotFoundError(f"未找到客户端配置: {self.config_path}")

        self.agent_id = self.config["agent_id"]
        self.sender_sid = self.config.get("sender_sid") or get_current_user_sid()
        self.private_key_path = resolve_path(self.config_path.parent, self.config["private_key_file"])
        self.server_public_key_path = resolve_path(self.config_path.parent, self.config["server_public_key_file"])
        self.server_ca_file = resolve_path(self.config_path.parent, self.config["server_ca_file"])
        self.auto_discovery = bool(self.config.get("auto_discovery", True))
        self.discovery_udp_port = int(self.config.get("discovery_udp_port", DEFAULT_DISCOVERY_UDP_PORT))
        self.simulated_ip = self.config.get("simulated_ip")
        self._apply_server_base_url(
            self.config.get("server_base_url") or DEFAULT_REMOTE_SERVER_BASE,
            persist=False,
        )

    def _save_config(self) -> None:
        """把运行时修正后的地址回写到固定客户端配置文件。"""
        self.config["agent_id"] = self.agent_id
        self.config["sender_sid"] = self.sender_sid
        write_json(self.config_path, self.config)

    def _apply_server_base_url(self, base_url: str, *, persist: bool = True) -> None:
        """把新的服务端地址同步到所有相关入口。"""
        urls = _build_server_urls(base_url)
        self.server_base_url = urls["server_base_url"]
        self.endpoint = urls["server_endpoint"]
        self.config.update(urls)
        if persist:
            self._save_config()

    def _refresh_server_route(self, *, force: bool = False) -> bool:
        """尝试通过 UDP 发现刷新服务端地址。

        返回值表示地址是否发生了变化。
        """
        if not self.auto_discovery and not force:
            return False

        discovered_base_url = _discover_server_base_url(
            udp_port=self.discovery_udp_port,
            fallback_base_url=self.server_base_url,
        )
        if discovered_base_url == self.server_base_url:
            return False

        self._apply_server_base_url(discovered_base_url, persist=True)
        return True

    def _refresh_server_certificate(self) -> bool:
        """从当前服务端地址重新抓取自签证书并覆盖本地信任文件。"""
        parsed = urlparse(self.server_base_url)
        if not parsed.hostname:
            return False
        cert_pem = ssl.get_server_certificate((parsed.hostname, parsed.port or 443))
        self.server_ca_file.write_text(cert_pem, encoding="utf-8")
        return True

    def build_request(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        recipient: str | None = DEFAULT_SERVER_AGENT,
        override_agent_id: str | None = None,
        tamper_after_sign: bool = False,
    ) -> ATPEnvelope:
        """构造一条 request/response 类型消息并完成签名。"""
        envelope = ATPEnvelope.create(
            kind="request",
            action=action,
            sender=override_agent_id or self.agent_id,
            sender_sid=self.sender_sid,
            recipient=recipient,
            payload=payload,
        )
        envelope.signature = sign_payload(envelope.unsigned_dict(), self.private_key_path)
        if tamper_after_sign:
            envelope.payload["tampered"] = True
        return envelope

    def build_message(self, recipient: str, payload: dict[str, Any]) -> ATPEnvelope:
        """构造一条异步 message 消息并完成签名。"""
        envelope = ATPEnvelope.create(
            kind="message",
            action="message.send",
            sender=self.agent_id,
            sender_sid=self.sender_sid,
            recipient=recipient,
            payload=payload,
        )
        envelope.signature = sign_payload(envelope.unsigned_dict(), self.private_key_path)
        return envelope

    def request(self, action: str, payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        """便捷方法：直接发送一条 request 消息。"""
        return self.send_envelope(self.build_request(action, payload, **kwargs))

    def send_envelope(self, envelope: ATPEnvelope, *, legacy_tls12: bool = False) -> dict[str, Any]:
        """发送任意 ATP 消息。"""
        # 每次正式发包前都先尝试发现一次服务端，解决服务器 IP 改变后的地址漂移问题。
        self._refresh_server_route()

        headers = {"Content-Type": "application/json; charset=utf-8"}
        if self.simulated_ip:
            headers["X-ATP-Simulated-IP"] = self.simulated_ip

        last_error: urllib.error.URLError | None = None
        for attempt in range(2):
            context = _build_ssl_context(self.server_ca_file, legacy_tls12=legacy_tls12)
            request = urllib.request.Request(
                self.endpoint,
                data=json.dumps(envelope.to_dict(), ensure_ascii=False).encode("utf-8"),
                headers=headers,
                method="POST",
            )

            try:
                with urllib.request.urlopen(request, context=context, timeout=30) as response:
                    body = json.loads(response.read().decode("utf-8"))
                    status = response.status
                    break
            except urllib.error.HTTPError as error:
                raw_body = error.read().decode("utf-8", errors="replace")
                try:
                    body = json.loads(raw_body)
                except json.JSONDecodeError:
                    body = {"accepted": False, "reason": raw_body}
                status = error.code
                break
            except urllib.error.URLError as error:
                last_error = error
                # 第一次失败时再强制发现一次，避免客户端还在用旧 IP。
                if attempt == 0:
                    route_changed = self._refresh_server_route(force=True)
                    cert_refreshed = False
                    try:
                        cert_refreshed = self._refresh_server_certificate()
                    except Exception:
                        cert_refreshed = False
                    if route_changed or cert_refreshed:
                        continue
                raise ConnectionError(f"无法连接服务器: {error.reason}") from error
        else:
            reason = getattr(last_error, "reason", "unknown")
            raise ConnectionError(f"无法连接服务器: {reason}")

        if isinstance(body, dict) and "signature" in body:
            body["server_signature_verified"] = verify_payload(
                {key: value for key, value in body.items() if key != "signature"},
                body["signature"],
                self.server_public_key_path,
            )
        return {"http_status": status, "body": body}

    def get_json(self, url: str) -> dict[str, Any]:
        """拉取服务端公开的发现与认证材料。"""
        original_base_url = self.server_base_url
        self._refresh_server_route()
        if url.startswith(original_base_url):
            url = self.server_base_url + url[len(original_base_url):]
        last_error: urllib.error.URLError | None = None
        for attempt in range(2):
            context = _build_ssl_context(self.server_ca_file)
            request = urllib.request.Request(url, method="GET")
            try:
                with urllib.request.urlopen(request, context=context, timeout=15) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.URLError as error:
                last_error = error
                if attempt == 0:
                    route_changed = self._refresh_server_route(force=True)
                    cert_refreshed = False
                    try:
                        cert_refreshed = self._refresh_server_certificate()
                    except Exception:
                        cert_refreshed = False
                    if route_changed:
                        if url.startswith(original_base_url):
                            url = self.server_base_url + url[len(original_base_url):]
                    if route_changed or cert_refreshed:
                        continue
                raise ConnectionError(f"无法连接服务器: {error.reason}") from error
        reason = getattr(last_error, "reason", "unknown")
        raise ConnectionError(f"无法连接服务器: {reason}")


def _print_title(title: str) -> None:
    print()
    print(SEPARATOR)
    print(title)
    print(SEPARATOR)


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _prompt_text(label: str, default: str | None = None, *, allow_empty: bool = False) -> str:
    """读取一段文本输入，并在允许时自动使用默认值。"""
    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        value = input(f"{label}{suffix}: ").strip()
        if value:
            return value
        if default is not None:
            return default
        if allow_empty:
            return ""
        print("输入不能为空，请重新输入。")


def _prompt_int(label: str, default: int) -> int:
    """读取一个整数输入。"""
    while True:
        raw = _prompt_text(label, str(default))
        try:
            return int(raw)
        except ValueError:
            print("请输入数字。")


def _prompt_json_payload(label: str, default: str = "{}") -> dict[str, Any]:
    """读取一段 JSON 对象文本。"""
    while True:
        raw = _prompt_text(label, default, allow_empty=True)
        try:
            data = json.loads(raw or "{}")
        except json.JSONDecodeError as error:
            print(f"JSON 格式错误: {error}")
            continue
        if isinstance(data, dict):
            return data
        print("请输入 JSON 对象。")


def _prompt_client_config_path() -> Path:
    """返回客户端固定配置路径。"""
    return DEFAULT_CLIENT_CONFIG.expanduser().resolve()


def _load_client_interactively() -> ATPClient | None:
    """从固定位置加载客户端配置。"""
    config_path = _prompt_client_config_path()
    if not config_path.exists():
        print(f"固定使用客户端配置: {config_path}")
        print("还没有找到客户端配置，请先执行“1. 远程配对初始化”。")
        return None
    return ATPClient(config_path)


def _refresh_client_route_preview(config_path: Path) -> None:
    """菜单展示前顺手刷新一次客户端保存的服务端地址。"""
    if not config_path.exists():
        return
    try:
        ATPClient(config_path)._refresh_server_route()
    except Exception:
        pass


def _write_bootstrap_server_cert(server_base_url: str, output_dir: Path) -> Path:
    """首次配对时抓取服务端证书，作为 bootstrap 阶段的临时信任材料。"""
    parsed = urlparse(server_base_url)
    if not parsed.hostname:
        raise ValueError("无法从服务器地址中解析主机名。")

    cert_pem = ssl.get_server_certificate((parsed.hostname, parsed.port or 443))
    bootstrap_dir = output_dir / "bootstrap"
    bootstrap_dir.mkdir(parents=True, exist_ok=True)
    cert_path = bootstrap_dir / "server-bootstrap-cert.pem"
    cert_path.write_text(cert_pem, encoding="utf-8")
    return cert_path


def _post_json(url: str, payload: dict[str, Any], *, cafile: Path, timeout: int = 30) -> dict[str, Any]:
    """发送 bootstrap 阶段使用的简单 JSON POST 请求。"""
    context = _build_ssl_context(cafile)
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raw_body = error.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw_body)
        except json.JSONDecodeError:
            return {"accepted": False, "reason": raw_body, "http_status": error.code}
    except urllib.error.URLError as error:
        raise ConnectionError(f"无法连接服务器: {error.reason}") from error


def initialize_client_remotely_interactively() -> None:
    """执行当前默认的首次初始化流程。"""
    _print_title("远程配对初始化")
    output_dir = DEFAULT_CLIENT_RUNTIME.expanduser().resolve()
    server_base_url = _discover_server_base_url(
        udp_port=DEFAULT_DISCOVERY_UDP_PORT,
        fallback_base_url=DEFAULT_REMOTE_SERVER_BASE,
    )
    client_name = get_device_name()
    pairing_code = _prompt_text("6位接入码").strip().upper()

    print(f"自动发现到服务器地址: {server_base_url}")
    print(f"自动识别客户端设备名: {client_name}")
    print(f"固定使用客户端输出目录: {output_dir}")

    bootstrap_cert = _write_bootstrap_server_cert(server_base_url, output_dir)
    template_result = _post_json(
        f"{server_base_url}/.well-known/atp/v1/bootstrap/template",
        {"pairing_code": pairing_code, "client_name": client_name},
        cafile=bootstrap_cert,
    )
    if not template_result.get("accepted"):
        raise ValueError(template_result.get("reason", "服务端拒绝下发配对模板。"))

    bundle = template_result.get("bundle")
    if not isinstance(bundle, dict):
        raise ValueError("服务端返回的配对模板格式无效。")

    init_result, registration = initialize_client_from_pairing_bundle(
        pairing_bundle=bundle,
        output_dir=output_dir,
    )
    register_result = _post_json(
        f"{server_base_url}/.well-known/atp/v1/bootstrap/register",
        {
            "pairing_code": pairing_code,
            "bootstrap_token": str((bundle.get("pairing") or {}).get("bootstrap_token", "")),
            "registration": registration,
        },
        cafile=output_dir / "server" / "server-cert.pem",
    )
    if not register_result.get("accepted"):
        raise ValueError(register_result.get("reason", "服务端拒绝客户端注册。"))

    _print_json(
        {
            "mode": "client_remote_initialized",
            "server_base_url": server_base_url,
            "client_name": client_name,
            "client": init_result,
            "server_register_result": register_result.get("result", {}),
        }
    )


def send_system_info_interactively() -> None:
    _print_title("测试连接")
    client = _load_client_interactively()
    if client is None:
        return
    _print_json(client.request("system_info", {}))


def ask_model_interactively() -> None:
    _print_title("调用千问/第三方模型")
    client = _load_client_interactively()
    if client is None:
        return

    result = client.request(
        "model_infer",
        {
            "prompt": _prompt_text("请输入问题"),
            "system_prompt": _prompt_text("系统提示词（可留空）", "", allow_empty=True),
        },
    )

    try:
        output_text = str(result["body"]["payload"]["result"]["output_text"])
        if output_text:
            print("模型回答：")
            print(output_text)
            print()
    except Exception:
        pass

    _print_json(result)


def send_async_message_interactively() -> None:
    _print_title("发送异步消息")
    client = _load_client_interactively()
    if client is None:
        return
    recipient = _prompt_text("目标 Agent ID", DEFAULT_SERVER_AGENT)
    payload = _prompt_json_payload("消息 JSON", '{"text":"hello from client"}')
    _print_json(client.send_envelope(client.build_message(recipient, payload)))


def poll_messages_interactively() -> None:
    _print_title("拉取异步消息")
    client = _load_client_interactively()
    if client is None:
        return
    _print_json(client.request("message.poll", {"limit": _prompt_int("最多拉取多少条", 10)}))


def subscribe_event_interactively() -> None:
    _print_title("订阅事件")
    client = _load_client_interactively()
    if client is None:
        return
    _print_json(client.request("event.subscribe", {"event": _prompt_text("事件名", "server.status")}))


def poll_event_interactively() -> None:
    _print_title("拉取事件")
    client = _load_client_interactively()
    if client is None:
        return
    _print_json(client.request("event.poll", {"limit": _prompt_int("最多拉取多少条", 10)}))


def inspect_server_metadata_interactively() -> None:
    _print_title("发现与认证信息")
    client = _load_client_interactively()
    if client is None:
        return
    payload = {
        "capabilities": client.get_json(client.config.get("capabilities_endpoint", f"{client.server_base_url}/.well-known/atp/v1/capabilities")),
        "discovery": client.get_json(client.config.get("discovery_endpoint", f"{client.server_base_url}/.well-known/atp/v1/discovery")),
        "ats": client.get_json(client.config.get("ats_url", f"{client.server_base_url}/.well-known/atp/v1/ats")),
        "atk": client.get_json(client.config.get("atk_url", f"{client.server_base_url}/.well-known/atp/v1/atk/default")),
    }
    _print_json(payload)


def attack_mode_interactively() -> None:
    _print_title("研究模式：恶意环境测试")
    client = _load_client_interactively()
    if client is None:
        return

    print("1. 伪造 Agent ID")
    print("2. 签名后篡改内容")
    print("3. 重放同一请求")
    print("4. 高频刷屏")
    choice = _prompt_text("请选择攻击模式编号", "1")

    if choice == "1":
        _print_json(
            {
                "mode": "spoof",
                "result": client.request(
                    "system_info",
                    {},
                    override_agent_id=_prompt_text("伪造 Agent ID", "family-pc@home-atp.local"),
                ),
            }
        )
    elif choice == "2":
        _print_json(
            {
                "mode": "tamper",
                "result": client.request(
                    "model_infer",
                    _prompt_json_payload("payload", '{"prompt":"请帮我查看系统状态"}'),
                    tamper_after_sign=True,
                ),
            }
        )
    elif choice == "3":
        envelope = client.build_request("system_info", {})
        _print_json(
            {
                "mode": "replay",
                "first": client.send_envelope(envelope),
                "second": client.send_envelope(envelope),
            }
        )
    elif choice == "4":
        count = _prompt_int("连续发送多少次", 10)
        _print_json(
            {
                "mode": "flood",
                "count": count,
                "results": [client.request("system_info", {}) for _ in range(count)],
            }
        )
    else:
        print("请输入 1 到 4 之间的编号。")


def show_client_summary() -> None:
    _print_title("当前客户端配置")
    config_path = _prompt_client_config_path()
    _refresh_client_route_preview(config_path)
    print(f"固定使用客户端配置: {config_path}")
    config = read_json(config_path, {})
    if not config:
        print(f"未找到客户端配置: {config_path}")
        return

    print(f"配置文件: {config_path}")
    print(f"Agent ID: {config.get('agent_id', 'unknown')}")
    print(f"自动发现: {config.get('auto_discovery', True)}")
    print(f"发现端口: {config.get('discovery_udp_port', DEFAULT_DISCOVERY_UDP_PORT)}")
    print(f"服务器基地址: {config.get('server_base_url', 'unknown')}")
    print(f"标准消息入口: {config.get('server_endpoint', 'unknown')}")
    print(f"发现入口: {config.get('discovery_endpoint', 'unknown')}")
    print(f"ATS 材料入口: {config.get('ats_url', 'unknown')}")
    print(f"ATK 材料入口: {config.get('atk_url', 'unknown')}")


def run_atp_features_menu() -> None:
    while True:
        _print_title("ATP 功能与研究验证")
        print("1. 发送异步消息")
        print("2. 拉取异步消息")
        print("3. 订阅事件")
        print("4. 拉取事件")
        print("5. 查看发现与认证信息")
        print("6. 恶意环境测试")
        print("0. 返回")
        choice = _prompt_text("请选择操作编号", "1")

        if choice == "1":
            send_async_message_interactively()
        elif choice == "2":
            poll_messages_interactively()
        elif choice == "3":
            subscribe_event_interactively()
        elif choice == "4":
            poll_event_interactively()
        elif choice == "5":
            inspect_server_metadata_interactively()
        elif choice == "6":
            attack_mode_interactively()
        elif choice == "0":
            return
        else:
            print("请输入 0 到 6 之间的编号。")


def run_interactive_menu() -> int:
    while True:
        _print_title("ATPClaw 客户端控制台")
        if DEFAULT_CLIENT_CONFIG.exists():
            _refresh_client_route_preview(DEFAULT_CLIENT_CONFIG)
            config = read_json(DEFAULT_CLIENT_CONFIG, {})
            print(f"默认配置: {DEFAULT_CLIENT_CONFIG}")
            print(f"当前 Agent: {config.get('agent_id', 'unknown')}")
            print(f"当前服务器: {config.get('server_endpoint', 'unknown')}")
        else:
            print("当前还没有检测到默认客户端配置，建议先执行“1. 远程配对初始化”。")

        print()
        print("1. 远程配对初始化")
        print("2. 测试连接（request/response）")
        print("3. 调用千问/第三方模型")
        print("4. ATP 功能与研究验证")
        print("5. 查看当前客户端配置")
        print("0. 退出")

        choice = _prompt_text("请选择操作编号", "2" if DEFAULT_CLIENT_CONFIG.exists() else "1")
        try:
            if choice == "1":
                initialize_client_remotely_interactively()
            elif choice == "2":
                send_system_info_interactively()
            elif choice == "3":
                ask_model_interactively()
            elif choice == "4":
                run_atp_features_menu()
            elif choice == "5":
                show_client_summary()
            elif choice == "0":
                return 0
            else:
                print("请输入 0 到 5 之间的编号。")
        except Exception as error:
            print(f"操作失败: {error}")


def main(argv: list[str] | None = None) -> int:
    """统一入口。

    保留 `argv` 参数只是为了兼容外部测试调用；实际面向用户时固定进入菜单。
    """
    _ = argv
    return run_interactive_menu()


if __name__ == "__main__":
    raise SystemExit(main())
