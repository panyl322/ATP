"""真实多设备部署辅助逻辑。

这个模块解决的是“1 台服务端 + 多台真实客户端”的落地问题：

- 初始化服务端运行目录
- 为某台客户端导出模板
- 在客户端本机生成自己的密钥和配置
- 把客户端公钥回传给服务端批准
"""

from __future__ import annotations

import re
import secrets
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import read_json, resolve_path, write_json
from .crypto_utils import generate_ed25519_keypair, generate_self_signed_certificate
from .windows import get_current_user_sid, get_primary_ip

DEFAULT_ALLOWED_ACTIONS = [
    "system_info",
    "model_infer",
    "message.send",
    "message.poll",
    "event.subscribe",
    "event.poll",
    "server.status",
]
PAIRING_CODE_LENGTH = 6
DEFAULT_PAIRING_TTL_MINUTES = 10


def _public_host_mode(raw_public_host: str | None) -> str:
    """判断服务端地址是固定模式还是自动模式。"""
    value = str(raw_public_host or "").strip().lower()
    if value in {"", "auto"}:
        return "auto"
    return "fixed"


def resolve_public_host(raw_public_host: str | None) -> str:
    """把服务端对外地址解析成真正可写入配置的值。"""
    if _public_host_mode(raw_public_host) == "auto":
        return get_primary_ip()
    return str(raw_public_host).strip()


def build_provider_config(provider_type: str) -> dict[str, Any]:
    """根据 provider 类型生成配置片段。

    这里保留一份轻量实现，避免 `deploy -> demo -> server` 的循环导入。
    """
    if provider_type == "qwen_bailian":
        return {
            "type": "qwen_bailian",
            "endpoint": "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            "model": "qwen-plus",
            "api_key_env": "DASHSCOPE_API_KEY",
            "timeout_seconds": 30,
        }
    if provider_type == "openai_compatible":
        return {
            "type": "openai_compatible",
            "endpoint": "https://api.openai.com/v1/chat/completions",
            "model": "gpt-4.1-mini",
            "api_key_env": "OPENAI_API_KEY",
            "timeout_seconds": 30,
        }
    return {"type": "mock", "model": "mock-home-agent"}


def slugify_client_name(name: str) -> str:
    """把客户端名称规范化为安全的目录 / Agent 片段。"""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip().lower()).strip("-")
    if not slug:
        raise ValueError("client name 不能为空")
    return slug


def make_agent_id(client_name: str) -> str:
    """根据客户端名称生成标准 Agent ID。"""
    return f"{slugify_client_name(client_name)}@home-atp.local"


def _utc_iso_from_ts(timestamp: float) -> str:
    """把 Unix 时间戳转换成带 Z 后缀的 UTC 字符串。"""
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def _runtime_root_from_server_config(server_config_path: Path) -> Path:
    """根据服务端配置路径反推运行根目录。"""
    return server_config_path.resolve().parent.parent


def _pairing_store_path(server_config_path: Path) -> Path:
    """返回配对会话存储文件路径。"""
    return _runtime_root_from_server_config(server_config_path) / "onboarding" / "pairings.json"


def _load_pairing_store(server_config_path: Path) -> tuple[Path, dict[str, Any]]:
    """读取并清理配对会话存储。

    配对会话单独落盘到 `onboarding/pairings.json`，目的是让服务端：
    - 重启后仍然记得尚未过期的配对码
    - 不需要额外数据库也能管理一次性引导状态
    """
    store_path = _pairing_store_path(server_config_path)
    store = read_json(store_path, {"sessions": {}, "rolling_code": {}, "tokens": {}})
    _purge_expired_pairings(store)
    write_json(store_path, store)
    return store_path, store


def _purge_expired_pairings(store: dict[str, Any]) -> None:
    """清理已过期的配对会话。"""
    sessions = store.setdefault("sessions", {})
    now = time.time()
    expired_codes = [
        code
        for code, session in sessions.items()
        if float(session.get("expires_at_ts", 0)) <= now
    ]
    for code in expired_codes:
        sessions.pop(code, None)

    rolling = store.setdefault("rolling_code", {})
    if rolling and float(rolling.get("expires_at_ts", 0)) <= now:
        store["rolling_code"] = {}

    tokens = store.setdefault("tokens", {})
    expired_tokens = [
        token
        for token, item in tokens.items()
        if float(item.get("expires_at_ts", 0)) <= now
    ]
    for token in expired_tokens:
        tokens.pop(token, None)


def _generate_pairing_code(length: int = PAIRING_CODE_LENGTH) -> str:
    """生成便于人工输入的一次性配对码。

    这里固定改成 6 位随机数字，原因是：
    - 用户在手机或另一台电脑上手输更方便
    - 数字码更接近日常“接入码 / 验证码”的使用习惯
    - 配合较短有效期，足够当前家庭级研究原型使用
    """
    upper_bound = 10**length
    return f"{secrets.randbelow(upper_bound):0{length}d}"


def _generate_bootstrap_token() -> str:
    """生成一次性 bootstrap token。

    接入码用于“你是否知道这次配对的口令”，
    而 bootstrap token 用于“你是不是刚刚通过模板下发拿到上下文的同一方”。
    """
    return secrets.token_urlsafe(24)


def get_or_refresh_rolling_pairing(
    server_config_path: Path,
    *,
    bind_sid: bool = True,
    ttl_minutes: int = DEFAULT_PAIRING_TTL_MINUTES,
) -> dict[str, Any]:
    """获取当前滚动接入码；若已过期则自动生成新的。

    这是当前默认接入模式：
    - 服务端始终存在一个当前有效的 6 位接入码
    - 接入码过期后，下一次读取时会自动换成新的
    - 管理员不需要再手工为每台设备单独生成配对码
    """
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    store_path, store = _load_pairing_store(server_config_path)
    rolling = store.setdefault("rolling_code", {})
    if not rolling:
        expires_at_ts = time.time() + max(ttl_minutes, 1) * 60
        rolling = {
            "pairing_code": _generate_pairing_code(),
            "created_at": _utc_iso_from_ts(time.time()),
            "expires_at": _utc_iso_from_ts(expires_at_ts),
            "expires_at_ts": expires_at_ts,
            "bind_sid": bind_sid,
            "allowed_actions": list(DEFAULT_ALLOWED_ACTIONS),
        }
        store["rolling_code"] = rolling
        write_json(store_path, store)

    public_host = server_config.get("public_host") or server_config.get("host", "127.0.0.1")
    port = int(server_config.get("port", 7443))
    return {
        "mode": "rolling_pairing_code",
        "pairing_code": rolling["pairing_code"],
        "expires_at": rolling["expires_at"],
        "bind_sid": bool(rolling.get("bind_sid", bind_sid)),
        "allowed_actions": list(rolling.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS)),
        "server_base_url": f"https://{public_host}:{port}",
    }


def _get_pairing_session(
    server_config_path: Path,
    pairing_code: str,
) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    """读取某个仍有效的配对会话。"""
    normalized = pairing_code.strip().upper()
    store_path, store = _load_pairing_store(server_config_path)
    session = store.setdefault("sessions", {}).get(normalized)
    if not session:
        raise ValueError("配对码不存在、已过期，或者已经被使用。")
    return store_path, store, session


def initialize_server_environment(
    *,
    root: Path,
    bind_host: str,
    public_host: str,
    port: int,
    provider_type: str,
    force_tls_regeneration: bool = False,
) -> dict[str, Any]:
    """初始化服务端运行目录。

    这一步通常只在服务器上做一次，生成：
    - 服务端签名密钥
    - HTTPS 证书
    - 白名单 / 黑名单
    - 服务端配置文件
    """
    root = root.resolve()
    server_root = root / "server"
    onboarding_root = root / "onboarding"
    server_keys = server_root / "keys"
    server_tls = server_root / "tls"
    server_security = server_root / "security"
    server_logs = server_root / "logs"
    effective_public_host = resolve_public_host(public_host)
    public_host_mode = _public_host_mode(public_host)

    sid = get_current_user_sid()

    server_private = server_keys / "atp-private.pem"
    server_public = server_keys / "atp-public.pem"
    tls_cert = server_tls / "server-cert.pem"
    tls_key = server_tls / "server-key.pem"
    whitelist_file = server_security / "whitelist.json"
    blacklist_file = server_security / "blacklist.json"
    event_log = server_logs / "events.jsonl"
    server_config = server_root / "server.json"

    # 服务端同时有两套密钥：
    # 1. ATP 消息签名密钥
    # 2. HTTPS 传输证书对应的 TLS 密钥
    generate_ed25519_keypair(server_private, server_public)
    generate_self_signed_certificate(
        common_name=effective_public_host,
        cert_path=tls_cert,
        key_path=tls_key,
        extra_hosts=[effective_public_host, bind_host, "127.0.0.1", "localhost"],
        force=force_tls_regeneration,
    )

    # 白名单初始为空，后续由管理员逐台批准客户端。
    whitelist = read_json(
        whitelist_file,
        {
            "dangerous_terms": [
                "rmdir",
                "format",
                "remove-item",
                "shutdown /s",
                "powershell -enc",
                "cmd /c",
            ],
            "agents": {},
        },
    )
    write_json(whitelist_file, whitelist)
    write_json(blacklist_file, read_json(blacklist_file, {"agents": {}, "sources": {}}))
    event_log.parent.mkdir(parents=True, exist_ok=True)
    event_log.touch(exist_ok=True)
    onboarding_root.mkdir(parents=True, exist_ok=True)
    write_json(
        onboarding_root / "pairings.json",
        read_json(
            onboarding_root / "pairings.json",
            {"sessions": {}, "rolling_code": {}, "tokens": {}},
        ),
    )

    write_json(
        server_config,
        {
            "domain": "home-atp.local",
            "host": bind_host,
            "public_host": effective_public_host,
            "public_host_mode": public_host_mode,
            "port": port,
            "agent_id": "server@home-atp.local",
            "sender_sid": sid,
            "private_key_file": str(server_private),
            "public_key_file": str(server_public),
            "tls": {
                "cert_file": str(tls_cert),
                "key_file": str(tls_key),
            },
            "provider": build_provider_config(provider_type),
            "capabilities": [
                "message",
                "request-response",
                "event-subscription",
                "https",
                "json",
                "ed25519",
                "local-discovery",
                "home-ats-atk",
            ],
            "discovery": {
                "service": "_atp._tcp.local",
                "record_name": "_atp.home-atp.local",
                "udp_port": 7444,
                "path": "/.well-known/atp/v1/discovery",
            },
            "auth": {
                "ats_path": "/.well-known/atp/v1/ats",
                "atk_path": "/.well-known/atp/v1/atk/default",
                "atk_selector": "default",
                "atk_key_id": "default.atk._atp.home-atp.local",
            },
            "security": {
                "whitelist_file": str(whitelist_file),
                "blacklist_file": str(blacklist_file),
                "event_log_file": str(event_log),
                "replay_ttl_seconds": 300,
                "clock_skew_seconds": 300,
                "max_parallel_per_source": 5,
                "max_connects_per_minute": 20,
                "max_identical_payloads_per_minute": 10,
                "max_bootstrap_attempts_per_minute": 12,
                "bootstrap_failures_before_block": 5,
                "temp_block_seconds": 600,
                "signature_failures_before_block": 3,
            },
        },
    )

    return {
        "mode": "server_initialized",
        "root": str(root),
        "server_config": str(server_config),
        "public_host": effective_public_host,
        "public_host_mode": public_host_mode,
        "onboarding_dir": str(onboarding_root),
        "next_steps": [
            "在服务器上运行 run-server 启动服务端",
            "为每台客户端运行 export-client-template",
            "把导出的模板目录拷到客户端设备",
        ],
    }


def refresh_server_public_host(server_config_path: Path) -> dict[str, Any]:
    """在自动模式下刷新服务端当前对外地址。

    这个函数不会重建 ATP 签名密钥，也不会主动重建 TLS 证书。
    它只负责在网络环境发生变化后，把 `server.json` 中的 `public_host`
    更新成当前实际 IP，供发现、配对和客户端地址修正使用。
    """
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    mode = str(server_config.get("public_host_mode", "fixed")).strip().lower()
    previous_public_host = str(server_config.get("public_host", "")).strip()
    if mode != "auto":
        return {
            "mode": "server_public_host_refresh_skipped",
            "public_host_mode": mode,
            "public_host": previous_public_host,
            "changed": False,
        }

    current_public_host = get_primary_ip()
    changed = current_public_host != previous_public_host
    if changed:
        server_config["public_host"] = current_public_host
        write_json(server_config_path, server_config)

    return {
        "mode": "server_public_host_refreshed",
        "public_host_mode": mode,
        "previous_public_host": previous_public_host,
        "public_host": current_public_host,
        "changed": changed,
    }


def create_remote_pairing_session(
    *,
    server_config_path: Path,
    client_name: str,
    bind_sid: bool = True,
    ttl_minutes: int = DEFAULT_PAIRING_TTL_MINUTES,
) -> dict[str, Any]:
    """为某台客户端创建远程配对会话。

    这个会话用于替代“导出模板 -> 手工复制 -> 回传注册文件”的人工流程。
    当前默认策略是：
    - 配对码固定为 6 位随机数字
    - 配对码固定短时有效，过期后需要重新生成
    """
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    store_path, store = _load_pairing_store(server_config_path)
    sessions = store.setdefault("sessions", {})
    pairing_code = _generate_pairing_code()
    while pairing_code in sessions:
        pairing_code = _generate_pairing_code()

    expires_at_ts = time.time() + max(ttl_minutes, 1) * 60
    agent_id = make_agent_id(client_name)
    # 这里把“这个客户端以后应该叫什么 Agent、允许做什么、是否要绑定 SID”
    # 全部提前写进服务端的配对会话里。
    # 这样客户端后面即使自动注册，也只能注册成这一个预先约定好的身份，
    # 而不是拿到配对码后随便声明一个 Agent ID。
    sessions[pairing_code] = {
        "client_name": client_name,
        "agent_id": agent_id,
        "bind_sid": bind_sid,
        "allowed_actions": list(DEFAULT_ALLOWED_ACTIONS),
        "created_at": _utc_iso_from_ts(time.time()),
        "expires_at": _utc_iso_from_ts(expires_at_ts),
        "expires_at_ts": expires_at_ts,
    }
    write_json(store_path, store)

    public_host = server_config.get("public_host") or server_config.get("host", "127.0.0.1")
    port = int(server_config.get("port", 7443))
    return {
        "mode": "pairing_session_created",
        "client_name": client_name,
        "agent_id": agent_id,
        "pairing_code": pairing_code,
        "expires_at": sessions[pairing_code]["expires_at"],
        "bind_sid": bind_sid,
        "server_base_url": f"https://{public_host}:{port}",
        "next_steps": [
            "先启动服务端，让客户端可以通过网络访问服务器。",
            "在客户端选择“远程配对初始化”，输入当前配对码。",
            "客户端会自动完成初始化和注册，无需再复制模板或注册文件。",
        ],
    }


def build_remote_pairing_bundle(
    *,
    server_config_path: Path,
    pairing_code: str,
    client_name: str | None = None,
    source_id: str | None = None,
) -> dict[str, Any]:
    """根据配对码构造给客户端下发的初始化模板。"""
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    normalized = pairing_code.strip().upper()
    store_path, store = _load_pairing_store(server_config_path)
    session = store.setdefault("sessions", {}).get(normalized)
    bootstrap_context: dict[str, Any]
    if not session:
        rolling = get_or_refresh_rolling_pairing(server_config_path)
        if normalized != rolling["pairing_code"]:
            raise ValueError("接入码不存在或已过期。")
        if not client_name:
            raise ValueError("缺少客户端设备名称。")
        bootstrap_context = {
            "client_name": client_name,
            "agent_id": make_agent_id(client_name),
            "bind_sid": bool(rolling.get("bind_sid", True)),
            "allowed_actions": list(rolling.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS)),
            "expires_at": rolling["expires_at"],
            "expires_at_ts": time.time() + DEFAULT_PAIRING_TTL_MINUTES * 60,
        }
    else:
        bootstrap_context = dict(session)

    server_cert = resolve_path(server_config_path.parent, server_config["tls"]["cert_file"])
    server_public = resolve_path(server_config_path.parent, server_config["public_key_file"])
    public_host = server_config.get("public_host") or server_config.get("host", "127.0.0.1")
    auth = server_config.get("auth", {})
    discovery = server_config.get("discovery", {})
    base_url = f"https://{public_host}:{server_config['port']}"

    # 模板下发成功后，再额外发一枚一次性 bootstrap token。
    # 这样恶意节点即使后续看到了接入码，也不能直接伪造“注册阶段”的第二跳。
    bootstrap_token = _generate_bootstrap_token()
    store.setdefault("tokens", {})[bootstrap_token] = {
        "pairing_code": normalized,
        "agent_id": bootstrap_context["agent_id"],
        "client_name": bootstrap_context["client_name"],
        "bind_sid": bool(bootstrap_context.get("bind_sid", True)),
        "allowed_actions": list(
            bootstrap_context.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS)
        ),
        "source_id": source_id or "",
        "created_at": _utc_iso_from_ts(time.time()),
        "expires_at": bootstrap_context["expires_at"],
        "expires_at_ts": float(
            bootstrap_context.get("expires_at_ts", time.time() + DEFAULT_PAIRING_TTL_MINUTES * 60)
        ),
    }
    write_json(store_path, store)

    template = {
        "client_name": bootstrap_context["client_name"],
        "agent_id": bootstrap_context["agent_id"],
        "auto_discovery": True,
        "discovery_udp_port": int(discovery.get("udp_port", 7444)),
        "server_base_url": base_url,
        "server_domain": server_config.get("domain", "home-atp.local"),
        "server_endpoint": f"{base_url}/.well-known/atp/v1/message",
        "discovery_endpoint": f"{base_url}{discovery.get('path', '/.well-known/atp/v1/discovery')}",
        "capabilities_endpoint": f"{base_url}/.well-known/atp/v1/capabilities",
        "ats_url": f"{base_url}{auth.get('ats_path', '/.well-known/atp/v1/ats')}",
        "atk_url": f"{base_url}{auth.get('atk_path', '/.well-known/atp/v1/atk/default')}",
        "allowed_actions": bootstrap_context.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS),
        "server_files": {
            "server_ca_file": "server/server-cert.pem",
            "server_public_key_file": "server/server-public.pem",
        },
    }
    return {
        "template": template,
        "server_cert_pem": server_cert.read_text(encoding="utf-8"),
        "server_public_key_pem": server_public.read_text(encoding="utf-8"),
        "pairing": {
            "pairing_code": normalized,
            "expires_at": bootstrap_context["expires_at"],
            "bootstrap_token": bootstrap_token,
        },
    }


def _initialize_client_from_parts(
    *,
    template: dict[str, Any],
    server_cert_pem: str,
    server_public_key_pem: str,
    output_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """根据模板与服务端文件内容初始化客户端。

    这里抽成共享逻辑，便于“本地模板模式”和“远程配对模式”复用同一套生成规则。
    """
    output_dir = output_dir.resolve()
    server_dir = output_dir / "server"
    keys_dir = output_dir / "keys"
    server_dir.mkdir(parents=True, exist_ok=True)
    keys_dir.mkdir(parents=True, exist_ok=True)

    # 这里把服务端证书和服务端 ATP 公钥都写到客户端本地，
    # 后续分别负责两件不同的事：
    # 1. `server-cert.pem` 用于 HTTPS/TLS 信任
    # 2. `server-public.pem` 用于验证服务端 ATP 响应签名
    (server_dir / "server-cert.pem").write_text(server_cert_pem, encoding="utf-8")
    (server_dir / "server-public.pem").write_text(server_public_key_pem, encoding="utf-8")

    private_key = keys_dir / "atp-private.pem"
    public_key = keys_dir / "atp-public.pem"
    generate_ed25519_keypair(private_key, public_key)

    sid = get_current_user_sid()
    client_config = {
        "agent_id": template["agent_id"],
        "sender_sid": sid,
        "private_key_file": "keys/atp-private.pem",
        "server_public_key_file": "server/server-public.pem",
        "server_ca_file": "server/server-cert.pem",
        "auto_discovery": bool(template.get("auto_discovery", True)),
        "discovery_udp_port": int(template.get("discovery_udp_port", 7444)),
        "server_base_url": template.get("server_base_url"),
        "server_domain": template.get("server_domain", "home-atp.local"),
        "server_endpoint": template["server_endpoint"],
        "discovery_endpoint": template.get("discovery_endpoint"),
        "capabilities_endpoint": template.get("capabilities_endpoint"),
        "ats_url": template.get("ats_url"),
        "atk_url": template.get("atk_url"),
    }
    write_json(output_dir / "client.json", client_config)

    # 自动注册阶段只会把客户端公钥和声明信息发给服务端；
    # 私钥始终留在客户端本机，不会上传给服务器。
    registration = {
        "agent_id": template["agent_id"],
        "sender_sid": sid,
        "allowed_actions": template.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS),
        "public_key_pem": public_key.read_text(encoding="utf-8"),
    }
    write_json(output_dir / "client-registration.json", registration)
    result = {
        "mode": "client_initialized",
        "client_config": str(output_dir / "client.json"),
        "registration_file": str(output_dir / "client-registration.json"),
        "next_steps": [
            "如果你走的是远程配对模式，客户端会继续自动把注册信息发给服务端。",
            "如果你走的是本地模板模式，请把 client-registration.json 发回服务器管理员。",
        ],
    }
    return result, registration


def export_client_template(
    *,
    server_config_path: Path,
    client_name: str,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """导出给某台客户端使用的初始化模板。

    模板里不包含客户端私钥；
    客户端私钥必须在客户端本机生成。
    """
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    slug = slugify_client_name(client_name)
    output_dir = (
        output_dir.resolve()
        if output_dir
        else server_config_path.parent.parent / "onboarding" / slug
    )
    output_dir.mkdir(parents=True, exist_ok=True)

    server_cert = resolve_path(server_config_path.parent, server_config["tls"]["cert_file"])
    server_public = resolve_path(server_config_path.parent, server_config["public_key_file"])
    public_host = server_config.get("public_host") or server_config.get("host", "127.0.0.1")

    template = {
        "client_name": client_name,
        "agent_id": make_agent_id(client_name),
        "auto_discovery": True,
        "discovery_udp_port": int(server_config.get("discovery", {}).get("udp_port", 7444)),
        "server_base_url": f"https://{public_host}:{server_config['port']}",
        "server_domain": server_config.get("domain", "home-atp.local"),
        "server_endpoint": f"https://{public_host}:{server_config['port']}/.well-known/atp/v1/message",
        "discovery_endpoint": f"https://{public_host}:{server_config['port']}/.well-known/atp/v1/discovery",
        "capabilities_endpoint": f"https://{public_host}:{server_config['port']}/.well-known/atp/v1/capabilities",
        "ats_url": f"https://{public_host}:{server_config['port']}/.well-known/atp/v1/ats",
        "atk_url": f"https://{public_host}:{server_config['port']}/.well-known/atp/v1/atk/default",
        "allowed_actions": DEFAULT_ALLOWED_ACTIONS,
        "server_files": {
            "server_ca_file": "server/server-cert.pem",
            "server_public_key_file": "server/server-public.pem",
        },
    }
    write_json(output_dir / "client-template.json", template)

    server_files_dir = output_dir / "server"
    server_files_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(server_cert, server_files_dir / "server-cert.pem")
    shutil.copy2(server_public, server_files_dir / "server-public.pem")

    # 给非技术用户准备一份很短的文字提示，便于随模板一起发给客户端。
    guide = (
        "1. 把这个目录整体拷到客户端设备。\n"
        "2. 在客户端运行: python run_atpclaw.py init-client --template-dir <本目录> --output-dir <客户端目录>\n"
        "3. 把生成的 client-registration.json 发回服务器管理员。\n"
    )
    (output_dir / "README-client.txt").write_text(guide, encoding="utf-8")

    return {
        "mode": "client_template_exported",
        "client_name": client_name,
        "agent_id": template["agent_id"],
        "template_dir": str(output_dir),
    }


def initialize_client_from_template(*, template_dir: Path, output_dir: Path) -> dict[str, Any]:
    """在客户端本机根据模板生成自己的运行目录。

    输出物包括：
    - 客户端私钥 / 公钥
    - 客户端配置文件
    - 发回服务端审批的注册文件
    """
    template_dir = template_dir.resolve()
    output_dir = output_dir.resolve()
    template = read_json(template_dir / "client-template.json", {})
    if not template:
        raise FileNotFoundError(f"未找到客户端模板: {template_dir / 'client-template.json'}")

    result, _ = _initialize_client_from_parts(
        template=template,
        server_cert_pem=(template_dir / "server" / "server-cert.pem").read_text(encoding="utf-8"),
        server_public_key_pem=(
            template_dir / "server" / "server-public.pem"
        ).read_text(encoding="utf-8"),
        output_dir=output_dir,
    )
    result["next_steps"] = [
        "把 client-registration.json 发回服务器管理员",
        "客户端获批后即可直接使用 client.json 发送请求",
    ]
    return result


def initialize_client_from_pairing_bundle(
    *,
    pairing_bundle: dict[str, Any],
    output_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """根据服务端远程下发的配对模板初始化客户端。"""
    template = pairing_bundle.get("template")
    if not isinstance(template, dict):
        raise ValueError("服务端返回的配对模板格式无效。")
    server_cert_pem = str(pairing_bundle.get("server_cert_pem", ""))
    server_public_key_pem = str(pairing_bundle.get("server_public_key_pem", ""))
    if not server_cert_pem or not server_public_key_pem:
        raise ValueError("服务端返回的证书或公钥内容为空。")
    return _initialize_client_from_parts(
        template=template,
        server_cert_pem=server_cert_pem,
        server_public_key_pem=server_public_key_pem,
        output_dir=output_dir,
    )


def approve_client_registration_data(
    *,
    server_config_path: Path,
    registration: dict[str, Any],
    bind_sid: bool,
    allowed_actions: list[str] | None = None,
) -> dict[str, Any]:
    """在服务端批准一份已经读入内存的客户端注册信息。"""
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    security = server_config["security"]
    whitelist_path = resolve_path(server_config_path.parent, security["whitelist_file"])
    whitelist = read_json(whitelist_path, {"dangerous_terms": [], "agents": {}})

    # 服务端只持久化客户端公钥，不代持私钥。
    # 白名单里记录的也是“哪个 Agent 对应哪把公钥、允许哪些动作、是否绑定 SID”。
    client_keys_dir = whitelist_path.parent / "clients"
    client_keys_dir.mkdir(parents=True, exist_ok=True)
    slug = slugify_client_name(registration["agent_id"].split("@", 1)[0])
    public_key_path = client_keys_dir / f"{slug}-public.pem"
    public_key_path.write_text(registration["public_key_pem"], encoding="utf-8")

    whitelist["agents"][registration["agent_id"]] = {
        "public_key_file": str(Path("clients") / public_key_path.name),
        "allowed_actions": allowed_actions or registration.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS),
        "expected_sid": registration.get("sender_sid") if bind_sid else None,
        "payload_allowlist": [],
    }
    write_json(whitelist_path, whitelist)

    return {
        "mode": "client_approved",
        "agent_id": registration["agent_id"],
        "public_key_file": str(public_key_path),
        "sid_bound": bind_sid,
    }


def approve_client_registration(
    *,
    server_config_path: Path,
    registration_path: Path,
    bind_sid: bool,
) -> dict[str, Any]:
    """在服务端批准某个客户端的注册信息。"""
    server_config_path = server_config_path.resolve()
    server_config = read_json(server_config_path, {})
    if not server_config:
        raise FileNotFoundError(f"未找到服务端配置: {server_config_path}")

    registration = read_json(registration_path.resolve(), {})
    if not registration:
        raise FileNotFoundError(f"未找到注册文件: {registration_path}")

    return approve_client_registration_data(
        server_config_path=server_config_path,
        registration=registration,
        bind_sid=bind_sid,
    )


def approve_pairing_registration(
    *,
    server_config_path: Path,
    pairing_code: str,
    registration: dict[str, Any],
    bootstrap_token: str | None = None,
    source_id: str | None = None,
) -> dict[str, Any]:
    """通过一次性配对码自动批准客户端注册。

    这里会额外校验 bootstrap token，避免恶意节点只拿到接入码后就跳过模板下发阶段
    直接伪造注册请求。
    """
    normalized = pairing_code.strip().upper()
    store_path, store = _load_pairing_store(server_config_path)
    token_map = store.setdefault("tokens", {})
    token_record = token_map.get((bootstrap_token or "").strip())
    if not token_record:
        raise ValueError("bootstrap token 不存在、已过期，或未经过模板下发阶段。")
    if token_record.get("pairing_code") != normalized:
        raise ValueError("bootstrap token 与接入码不匹配。")
    expected_source = str(token_record.get("source_id", "")).strip()
    if expected_source and source_id and expected_source != source_id:
        raise ValueError("注册来源与模板下发来源不一致。")
    if registration.get("agent_id") != token_record.get("agent_id"):
        raise ValueError("客户端注册信息与 bootstrap token 绑定的 Agent ID 不一致。")

    session = store.setdefault("sessions", {}).get(normalized)
    if session:
        # 兼容旧的“单设备专属配对码”模式。
        expected_agent_id = session["agent_id"]
        if registration.get("agent_id") != expected_agent_id:
            raise ValueError("客户端注册信息与配对码绑定的 Agent ID 不一致。")

        result = approve_client_registration_data(
            server_config_path=server_config_path,
            registration=registration,
            bind_sid=bool(session.get("bind_sid", True)),
            allowed_actions=list(session.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS)),
        )
        store.setdefault("sessions", {}).pop(normalized, None)
        token_map.pop((bootstrap_token or "").strip(), None)
        write_json(store_path, store)
        result["pairing_code_consumed"] = normalized
        result["bootstrap_token_consumed"] = bool(bootstrap_token)
        result["approved_via"] = "remote_pairing"
        return result

    rolling = get_or_refresh_rolling_pairing(server_config_path)
    if normalized != rolling["pairing_code"]:
        raise ValueError("接入码不存在或已过期。")

    result = approve_client_registration_data(
        server_config_path=server_config_path,
        registration=registration,
        bind_sid=bool(token_record.get("bind_sid", rolling.get("bind_sid", True))),
        allowed_actions=list(
            token_record.get("allowed_actions", rolling.get("allowed_actions", DEFAULT_ALLOWED_ACTIONS))
        ),
    )
    token_map.pop((bootstrap_token or "").strip(), None)
    write_json(store_path, store)
    result["bootstrap_token_consumed"] = bool(bootstrap_token)
    result["approved_via"] = "rolling_pairing"
    return result
