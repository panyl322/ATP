"""服务端安全策略核心。

按照你的研究方案，这里集中实现五类校验：

- Agent 白名单
- SID 绑定
- 时间戳偏差检查
- Nonce 重放检查
- 签名校验、危险语义拦截、重复 Payload 限流
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import append_jsonl, read_json, resolve_path, write_json
from .crypto_utils import canonical_json, sha256_text, verify_payload
from .models import ATPEnvelope, utc_now_iso

DEFAULT_DANGEROUS_TERMS = [
    "rmdir",
    "format",
    "del /f",
    "remove-item",
    "shutdown /s",
    "powershell -enc",
    "cmd /c",
    "invoke-webrequest",
]
AGENT_PATTERN = re.compile(r"^[A-Za-z0-9._-]+@home-atp\.local$")
ALLOWED_MESSAGE_KINDS = {"request", "response", "message", "event"}


@dataclass
class SecurityResult:
    """一次安全检查的结果。"""
    ok: bool
    status_code: int
    reason: str = ""


class SecurityManager:
    """服务端安全控制器。

    这个对象会在服务端常驻内存中维护：
    - 白名单 / 黑名单
    - 当前活跃连接数
    - 重放缓存
    - 签名失败统计
    - 重复 Payload 计数
    """
    def __init__(self, config_path: Path, security_config: dict[str, Any]) -> None:
        self.config_path = config_path.resolve()
        self.config_dir = self.config_path.parent
        self.security_config = security_config

        self.whitelist_path = resolve_path(
            self.config_dir, security_config["whitelist_file"]
        )
        self.blacklist_path = resolve_path(
            self.config_dir, security_config["blacklist_file"]
        )
        self.event_log_path = resolve_path(
            self.config_dir, security_config["event_log_file"]
        )

        self.lock = threading.RLock()
        self.replay_cache: dict[tuple[str, str], float] = {}
        self.connect_attempts: dict[str, deque[float]] = defaultdict(deque)
        self.active_connections: dict[str, int] = defaultdict(int)
        self.identical_payloads: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.signature_failures: dict[str, deque[float]] = defaultdict(deque)
        self.bootstrap_attempts: dict[str, deque[float]] = defaultdict(deque)
        self.bootstrap_failures: dict[str, deque[float]] = defaultdict(deque)

        self.whitelist = read_json(
            self.whitelist_path,
            {"agents": {}, "dangerous_terms": DEFAULT_DANGEROUS_TERMS},
        )
        self.blacklist = read_json(self.blacklist_path, {"agents": {}, "sources": {}})

    def reload_policies(self) -> None:
        """从磁盘重新加载白名单和黑名单。

        这样服务端运行期间如果有新的客户端获批，也不需要重启进程。
        """
        self.whitelist = read_json(
            self.whitelist_path,
            {"agents": {}, "dangerous_terms": DEFAULT_DANGEROUS_TERMS},
        )
        self.blacklist = read_json(self.blacklist_path, {"agents": {}, "sources": {}})

    def status_snapshot(self) -> dict[str, Any]:
        """返回当前安全状态快照，便于对外查看服务端状态。"""
        with self.lock:
            self.reload_policies()
            self._purge_state()
            blocked_sources = sorted(self.blacklist.get("sources", {}).keys())
            blocked_agents = sorted(self.blacklist.get("agents", {}).keys())
            return {
                "allowed_agents": sorted(self.whitelist.get("agents", {}).keys()),
                "blocked_sources": blocked_sources,
                "blocked_agents": blocked_agents,
                "active_connections": dict(self.active_connections),
                "bootstrap_attempts": {
                    source: len(queue) for source, queue in self.bootstrap_attempts.items() if queue
                },
            }

    def begin_bootstrap(self, source_id: str) -> SecurityResult:
        """在 bootstrap 阶段做单独频控。

        这样恶意节点即使没进入正式 ATP 请求，也不能无限刷接入码和注册接口。
        """
        with self.lock:
            self.reload_policies()
            self._purge_state()
            if self._is_source_blocked(source_id):
                return SecurityResult(False, 403, f"source {source_id} 已被拉黑")

            now = time.time()
            attempts = self.bootstrap_attempts[source_id]
            self._purge_queue(attempts, now, 60)
            attempts.append(now)
            limit = int(self.security_config.get("max_bootstrap_attempts_per_minute", 12))
            if len(attempts) > limit:
                self._block_source(
                    source_id,
                    f"一分钟内 bootstrap 次数超过 {limit}",
                    int(self.security_config.get("temp_block_seconds", 600)),
                )
                return SecurityResult(False, 429, "bootstrap 请求过多")
            return SecurityResult(True, 200, "")

    def record_bootstrap_result(self, source_id: str, *, ok: bool, reason: str = "") -> None:
        """记录 bootstrap 成败，用于恶意环境风控。"""
        with self.lock:
            if ok:
                self.bootstrap_failures.pop(source_id, None)
                return

            failures = self.bootstrap_failures[source_id]
            self._purge_queue(failures, time.time(), 300)
            failures.append(time.time())
            self._log_event(
                "bootstrap_failed",
                {"source": source_id, "reason": reason or "unknown"},
            )
            if len(failures) >= int(
                self.security_config.get("bootstrap_failures_before_block", 5)
            ):
                self._block_source(
                    source_id,
                    "短时间内 bootstrap 失败次数过多",
                    int(self.security_config.get("temp_block_seconds", 600)),
                )

    def begin_connection(self, source_id: str) -> SecurityResult:
        """在真正读取请求前，先做连接层校验。

        这里处理的是“来源 IP 维度”的风控：
        - 是否已经被拉黑
        - 一分钟内建连次数是否过多
        - 当前并发连接数是否超限
        """
        with self.lock:
            self.reload_policies()
            self._purge_state()
            if self._is_source_blocked(source_id):
                return SecurityResult(False, 403, f"source {source_id} 已被拉黑")

            now = time.time()
            # 记录建连时间窗口，防止频繁握手把服务端拖垮。
            attempts = self.connect_attempts[source_id]
            self._purge_queue(attempts, now, 60)
            attempts.append(now)

            max_connects = int(self.security_config.get("max_connects_per_minute", 5))
            if len(attempts) > max_connects:
                self._block_source(
                    source_id,
                    f"一分钟内连接次数超过 {max_connects}",
                    int(self.security_config.get("temp_block_seconds", 600)),
                )
                return SecurityResult(False, 429, "连接频率过高")

            max_parallel = int(self.security_config.get("max_parallel_per_source", 5))
            if self.active_connections[source_id] >= max_parallel:
                return SecurityResult(False, 429, "并发连接数过高")

            self.active_connections[source_id] += 1
            return SecurityResult(True, 200, "")

    def end_connection(self, source_id: str) -> None:
        """请求结束后减少活跃连接计数。"""
        with self.lock:
            if self.active_connections[source_id] > 0:
                self.active_connections[source_id] -= 1

    def validate_request(self, envelope: ATPEnvelope, source_id: str) -> SecurityResult:
        """对一条 ATP 请求做完整串行安全校验。

        校验顺序尽量从“便宜”到“昂贵”：
        先做格式和白名单判断，再做时间戳、重放、签名，
        最后再做语义和频率控制。
        """
        with self.lock:
            # 白名单和黑名单支持在服务端运行期间动态变化，
            # 因此每次验请求前都先从磁盘刷新一次策略。
            # 这样“刚刚自动批准的新客户端”可以立刻生效，不需要重启服务端。
            self.reload_policies()
            self._purge_state()

            # 1. 先看来源是否已被封禁。
            if self._is_source_blocked(source_id):
                return SecurityResult(False, 403, f"source {source_id} 已被拉黑")
            if self._is_agent_blocked(envelope.sender):
                return SecurityResult(False, 403, f"agent {envelope.sender} 已被拉黑")
            if envelope.kind not in ALLOWED_MESSAGE_KINDS:
                return SecurityResult(False, 400, "不支持的 ATP type")
            if not AGENT_PATTERN.match(envelope.sender):
                self._block_agent(envelope.sender, "Agent ID 格式不合法", 600)
                return SecurityResult(False, 403, "非法 Agent ID")

            # 2. 白名单与权限校验，确保只有已注册客户端能访问特定动作。
            agent_rule = self.whitelist.get("agents", {}).get(envelope.sender)
            if not agent_rule:
                self._log_event(
                    "unauthorized_agent",
                    {"agent_id": envelope.sender, "source": source_id},
                )
                return SecurityResult(False, 403, "Agent 不在白名单")

            allowed_actions = set(agent_rule.get("allowed_actions", []))
            if envelope.action not in allowed_actions:
                self._log_event(
                    "action_denied",
                    {"agent_id": envelope.sender, "action": envelope.action},
                )
                return SecurityResult(False, 403, "当前 Agent 无权执行该动作")

            # 3. 可选的 SID 绑定，确保 Agent ID 不是被其他 Windows 用户冒用。
            expected_sid = agent_rule.get("expected_sid")
            if expected_sid and expected_sid != envelope.sender_sid:
                self._block_agent(envelope.sender, "SID 绑定不一致", 600)
                return SecurityResult(False, 403, "SID 绑定校验失败")

            # 4. 时间戳检查，防止过旧或过远未来的请求进入后续流程。
            skew_limit = int(self.security_config.get("clock_skew_seconds", 300))
            if not self._timestamp_valid(envelope.timestamp, skew_limit):
                self._log_event(
                    "timestamp_invalid",
                    {"agent_id": envelope.sender, "timestamp": envelope.timestamp},
                )
                return SecurityResult(False, 400, "时间戳超出允许偏差")

            # 5. Nonce + Agent 组合用于重放检测。
            replay_key = (envelope.sender, envelope.nonce)
            if replay_key in self.replay_cache:
                self._log_event(
                    "replay_detected",
                    {
                        "agent_id": envelope.sender,
                        "source": source_id,
                        "nonce": envelope.nonce,
                    },
                )
                return SecurityResult(False, 409, "检测到重放攻击")

            # 6. Ed25519 验签，确认消息内容未被中途篡改。
            public_key_file = resolve_path(
                self.whitelist_path.parent, agent_rule["public_key_file"]
            )
            verified = verify_payload(
                envelope.unsigned_dict(), envelope.signature, public_key_file
            )
            if not verified:
                failures = self.signature_failures[source_id]
                self._purge_queue(failures, time.time(), 60)
                failures.append(time.time())
                self._log_event(
                    "signature_failed",
                    {"agent_id": envelope.sender, "source": source_id},
                )
                if len(failures) >= int(
                    self.security_config.get("signature_failures_before_block", 3)
                ):
                    self._block_source(
                        source_id,
                        "短时间内签名校验失败次数过多",
                        int(self.security_config.get("temp_block_seconds", 600)),
                    )
                return SecurityResult(False, 403, "签名校验失败")

            # 7. 语义层检查：即使签名正确，也不允许明显危险的语义请求。
            if self._payload_is_dangerous(
                envelope.payload, agent_rule.get("payload_allowlist", [])
            ):
                self._log_event(
                    "dangerous_payload",
                    {
                        "agent_id": envelope.sender,
                        "source": source_id,
                        "action": envelope.action,
                    },
                )
                return SecurityResult(False, 400, "危险语义请求已被拦截")

            # 8. 相同 Payload 高频请求视为资源滥用，达到阈值后临时拉黑。
            payload_hash = sha256_text(canonical_json(envelope.payload))
            rate_key = (envelope.sender, payload_hash)
            payload_attempts = self.identical_payloads[rate_key]
            self._purge_queue(payload_attempts, time.time(), 60)
            payload_attempts.append(time.time())
            if len(payload_attempts) >= int(
                self.security_config.get("max_identical_payloads_per_minute", 10)
            ):
                self._block_source(
                    source_id,
                    "一分钟内重复 Payload 次数过多",
                    int(self.security_config.get("temp_block_seconds", 600)),
                )
                return SecurityResult(False, 429, "重复请求过多，已临时拉黑")

            replay_ttl = int(self.security_config.get("replay_ttl_seconds", 300))
            self.replay_cache[replay_key] = time.time() + replay_ttl
            return SecurityResult(True, 200, "")

    def _payload_is_dangerous(self, payload: Any, allowlist: Iterable[str]) -> bool:
        """扫描 payload 中是否含有危险语义片段。"""
        allowlist_lower = {item.lower() for item in allowlist}
        dangerous_terms = [
            term.lower()
            for term in self.whitelist.get("dangerous_terms", DEFAULT_DANGEROUS_TERMS)
        ]
        for fragment in self._flatten_payload(payload):
            lowered = fragment.lower()
            if lowered in allowlist_lower:
                continue
            if any(term in lowered for term in dangerous_terms):
                return True
        return False

    def _flatten_payload(self, payload: Any) -> Iterable[str]:
        """把任意嵌套 payload 展平成字符串序列，便于统一扫描。"""
        if isinstance(payload, str):
            yield payload
            return
        if isinstance(payload, dict):
            for key, value in payload.items():
                yield str(key)
                yield from self._flatten_payload(value)
            return
        if isinstance(payload, list):
            for item in payload:
                yield from self._flatten_payload(item)
            return
        if payload is not None:
            yield str(payload)

    def _timestamp_valid(self, raw: str, skew_limit: int) -> bool:
        """判断时间戳是否在允许的时钟偏差范围内。"""
        try:
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            ts = datetime.fromisoformat(raw)
        except ValueError:
            return False
        now = datetime.now(timezone.utc)
        delta = abs((now - ts).total_seconds())
        return delta <= skew_limit

    def _block_source(self, source_id: str, reason: str, ttl_seconds: int) -> None:
        """把某个来源地址加入临时黑名单。"""
        self.blacklist.setdefault("sources", {})[source_id] = {
            "expires_at": time.time() + ttl_seconds,
            "reason": reason,
        }
        write_json(self.blacklist_path, self.blacklist)
        self._log_event(
            "source_blocked", {"source": source_id, "reason": reason, "ttl": ttl_seconds}
        )

    def _block_agent(self, agent_id: str, reason: str, ttl_seconds: int) -> None:
        """把某个 Agent ID 加入临时黑名单。"""
        self.blacklist.setdefault("agents", {})[agent_id] = {
            "expires_at": time.time() + ttl_seconds,
            "reason": reason,
        }
        write_json(self.blacklist_path, self.blacklist)
        self._log_event(
            "agent_blocked", {"agent_id": agent_id, "reason": reason, "ttl": ttl_seconds}
        )

    def _is_source_blocked(self, source_id: str) -> bool:
        """判断来源地址是否仍处于封禁期。"""
        record = self.blacklist.get("sources", {}).get(source_id)
        return self._record_active(record)

    def _is_agent_blocked(self, agent_id: str) -> bool:
        """判断 Agent ID 是否仍处于封禁期。"""
        record = self.blacklist.get("agents", {}).get(agent_id)
        return self._record_active(record)

    def _record_active(self, record: dict[str, Any] | None) -> bool:
        """黑名单记录存在且未过期则视为有效。"""
        if not record:
            return False
        expires_at = record.get("expires_at")
        return not expires_at or expires_at > time.time()

    def _purge_state(self) -> None:
        """清理所有过期内存状态和黑名单条目。"""
        now = time.time()
        self.replay_cache = {
            key: expires_at
            for key, expires_at in self.replay_cache.items()
            if expires_at > now
        }
        for queue in self.connect_attempts.values():
            self._purge_queue(queue, now, 60)
        for queue in self.identical_payloads.values():
            self._purge_queue(queue, now, 60)
        for queue in self.signature_failures.values():
            self._purge_queue(queue, now, 60)
        for queue in self.bootstrap_attempts.values():
            self._purge_queue(queue, now, 60)
        for queue in self.bootstrap_failures.values():
            self._purge_queue(queue, now, 300)
        for bucket in (self.blacklist.get("sources", {}), self.blacklist.get("agents", {})):
            expired = [
                key
                for key, record in bucket.items()
                if record.get("expires_at") and record["expires_at"] <= now
            ]
            for key in expired:
                bucket.pop(key, None)
        write_json(self.blacklist_path, self.blacklist)

    def _purge_queue(self, queue: deque[float], now: float, ttl_seconds: int) -> None:
        """清理时间窗口外的统计记录。"""
        while queue and queue[0] <= now - ttl_seconds:
            queue.popleft()

    def _log_event(self, event_type: str, payload: dict[str, Any]) -> None:
        """把安全事件写入 JSONL 日志。"""
        append_jsonl(
            self.event_log_path,
            {
                "timestamp": utc_now_iso(),
                "event_type": event_type,
                **payload,
            },
        )
