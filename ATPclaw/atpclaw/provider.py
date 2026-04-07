"""第三方大模型适配层。

服务端不会直接把具体供应商写死在业务逻辑里，
而是统一走这个模块，把“模型提供者”抽象出来。
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


class ProviderError(RuntimeError):
    """模型提供者调用失败时抛出的统一异常。"""
    pass


def _extract_openai_text(data: dict[str, Any]) -> str:
    """从 OpenAI 兼容接口的响应中提取纯文本结果。"""
    choices = data.get("choices") or []
    if not choices:
        return ""
    message = choices[0].get("message") or {}
    content = message.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        fragments = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                fragments.append(block.get("text", ""))
        return "\n".join(fragment for fragment in fragments if fragment)
    return json.dumps(content, ensure_ascii=False)


@dataclass
class MockProvider:
    """本地假模型。

    用于在没有联网或没有真实 API Key 时，
    先验证 ATP 协议链路是否通畅。
    """
    model: str = "mock-home-agent"

    def infer(
        self,
        prompt: str,
        system_prompt: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """返回一个固定格式的模拟响应。"""
        preview = prompt.strip()[:120]
        return {
            "provider": "mock",
            "model": self.model,
            "output_text": (
                "这是一个本地 mock 响应，用于验证 ATP 安全链路已经跑通。"
                f" 输入摘要: {preview}"
            ),
            "metadata": metadata or {},
            "system_prompt_applied": bool(system_prompt),
        }


@dataclass
class OpenAICompatibleProvider:
    """兼容 OpenAI Chat Completions 协议的提供者。"""
    endpoint: str
    model: str
    api_key_env: str
    timeout_seconds: int = 30
    extra_headers: dict[str, str] | None = None

    def infer(
        self,
        prompt: str,
        system_prompt: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """向兼容接口发起一次模型推理请求。"""
        api_key = os.getenv(self.api_key_env)
        if not api_key:
            raise ProviderError(
                f"环境变量 {self.api_key_env} 未设置，无法调用第三方 API。"
            )

        # 尽量保持和标准 Chat Completions 一致，便于后续切换供应商。
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        body = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }
        # 大多数兼容接口都接受 Bearer Token。
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        headers.update(self.extra_headers or {})
        request = urllib.request.Request(
            self.endpoint,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            details = error.read().decode("utf-8", errors="replace")
            raise ProviderError(f"第三方 API 返回 HTTP {error.code}: {details}") from error
        except urllib.error.URLError as error:
            raise ProviderError(f"第三方 API 调用失败: {error.reason}") from error

        return {
            "provider": "openai_compatible",
            "model": self.model,
            "output_text": _extract_openai_text(payload),
            "raw_id": payload.get("id"),
            "usage": payload.get("usage", {}),
            "metadata": metadata or {},
        }


def build_provider(config: dict[str, Any]) -> MockProvider | OpenAICompatibleProvider:
    """根据配置构造实际使用的模型提供者。"""
    provider_type = config.get("type", "mock")
    if provider_type == "mock":
        return MockProvider(model=config.get("model", "mock-home-agent"))
    if provider_type == "qwen_bailian":
        return OpenAICompatibleProvider(
            endpoint=config.get(
                "endpoint",
                "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            ),
            model=config.get("model", "qwen-plus"),
            api_key_env=config.get("api_key_env", "DASHSCOPE_API_KEY"),
            timeout_seconds=int(config.get("timeout_seconds", 30)),
            extra_headers=config.get("headers"),
        )
    if provider_type == "openai_compatible":
        return OpenAICompatibleProvider(
            endpoint=config["endpoint"],
            model=config["model"],
            api_key_env=config.get("api_key_env", "OPENAI_API_KEY"),
            timeout_seconds=int(config.get("timeout_seconds", 30)),
            extra_headers=config.get("headers"),
        )
    raise ValueError(f"不支持的 provider 类型: {provider_type}")
