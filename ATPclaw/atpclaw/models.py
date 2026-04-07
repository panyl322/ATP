"""ATPClaw 内部使用的消息模型。

这里的消息结构做了两层兼容：
1. 代码内部仍然保留 `sender` / `recipient` / `kind` 这类直观字段；
2. 对外序列化时，尽量贴近 ATP 草案里的 `from` / `to` / `type` 格式。

这样既方便当前项目继续维护，也能让协议外观更接近 ATP。
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

PROTOCOL_VERSION = "atpclaw/0.2"
DEFAULT_SIGNATURE_HEADERS = [
    "protocol_version",
    "type",
    "action",
    "message_id",
    "from",
    "to",
    "sender_sid",
    "timestamp",
    "nonce",
    "payload",
    "correlation_id",
    "subscription_id",
]


def utc_now_iso() -> str:
    """生成带 `Z` 后缀的 UTC 时间字符串。"""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class ATPEnvelope:
    """一条 ATPClaw 消息的标准结构。

    约定：
    - `kind`：request / response / message / event
    - `action`：业务动作，例如 `system_info` / `server.status`
    - `recipient`：异步消息和事件的目标 Agent
    - `correlation_id`：响应时指向原请求的 `message_id`
    - `subscription_id`：事件订阅链路里用于标识某次订阅关系
    - `signature`：ATP 风格的签名信封
    """

    protocol_version: str
    kind: str
    action: str
    message_id: str
    sender: str
    recipient: str | None
    sender_sid: str
    timestamp: str
    nonce: str
    payload: dict[str, Any]
    correlation_id: str | None = None
    subscription_id: str | None = None
    signature: dict[str, Any] | str = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        *,
        kind: str,
        action: str,
        sender: str,
        sender_sid: str,
        payload: dict[str, Any],
        recipient: str | None = None,
        correlation_id: str | None = None,
        subscription_id: str | None = None,
    ) -> "ATPEnvelope":
        """创建一条新消息，并自动补齐消息 ID、时间戳和 nonce。"""
        return cls(
            protocol_version=PROTOCOL_VERSION,
            kind=kind,
            action=action,
            message_id=str(uuid.uuid4()),
            sender=sender,
            recipient=recipient,
            sender_sid=sender_sid,
            timestamp=utc_now_iso(),
            nonce=secrets.token_hex(16),
            payload=payload,
            correlation_id=correlation_id,
            subscription_id=subscription_id,
        )

    def wire_dict(self, *, include_signature: bool = True) -> dict[str, Any]:
        """返回用于传输的 ATP 风格字典。"""
        data: dict[str, Any] = {
            "protocol_version": self.protocol_version,
            "type": self.kind,
            "action": self.action,
            "message_id": self.message_id,
            "from": self.sender,
            "to": self.recipient,
            "sender_sid": self.sender_sid,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "payload": self.payload,
        }
        if self.correlation_id:
            data["correlation_id"] = self.correlation_id
        if self.subscription_id:
            data["subscription_id"] = self.subscription_id
        if include_signature and self.signature:
            data["signature"] = self.signature
        return data

    def unsigned_dict(self) -> dict[str, Any]:
        """返回用于签名和验签的消息内容。"""
        return self.wire_dict(include_signature=False)

    def to_dict(self) -> dict[str, Any]:
        """把消息对象转换为普通字典，便于 JSON 序列化。"""
        return self.wire_dict(include_signature=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ATPEnvelope":
        """从字典恢复为消息对象。

        兼容两种输入：
        - 新格式：`type` / `from` / `to`
        - 旧格式：`kind` / `sender` / `recipient`
        """
        return cls(
            protocol_version=data.get("protocol_version", PROTOCOL_VERSION),
            kind=data.get("type") or data["kind"],
            action=data["action"],
            message_id=data["message_id"],
            sender=data.get("from") or data["sender"],
            recipient=data.get("to") if "to" in data else data.get("recipient"),
            sender_sid=data["sender_sid"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            payload=data.get("payload", {}),
            correlation_id=data.get("correlation_id"),
            subscription_id=data.get("subscription_id"),
            signature=data.get("signature", {}),
        )
