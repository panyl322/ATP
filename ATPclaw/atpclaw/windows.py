"""Windows 环境辅助函数。

这些函数只负责读取当前系统状态，不直接修改系统设置。
它们主要给服务端和客户端提供：

- 当前用户 SID
- Windows 版本信息
- 当前设备名
- 当前最适合对外通信的 IPv4 地址
"""

from __future__ import annotations

import platform
import socket
import subprocess
from ipaddress import ip_address
from typing import Any


def _is_usable_ipv4(value: str) -> bool:
    """判断一个 IPv4 地址是否适合作为对外通信地址。"""
    try:
        ip = ip_address(value)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return False
    return True


def get_current_user_sid() -> str:
    """读取当前 Windows 用户 SID。"""
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        sid = completed.stdout.strip()
        if sid:
            return sid
    except Exception:
        pass
    return f"UNKNOWN-{platform.node()}"


def get_windows_version() -> dict[str, Any]:
    """返回当前 Windows 设备的基础版本信息。"""
    uname = platform.uname()
    return {
        "system": uname.system,
        "release": uname.release,
        "version": uname.version,
        "machine": uname.machine,
        "hostname": uname.node,
    }


def get_device_name() -> str:
    """返回当前设备名。"""
    return platform.node() or "client-pc"


def get_primary_ip() -> str:
    """尽量返回当前机器最适合提供服务的 IPv4 地址。

    优先顺序如下：
    1. 主机名可解析出的私有 IPv4
    2. 通过默认路由探测出的出站 IPv4
    3. 其他可用的非回环 IPv4
    4. 最终回退到 127.0.0.1
    """
    candidates: list[str] = []

    try:
        hostname = socket.gethostname()
        _, _, addresses = socket.gethostbyname_ex(hostname)
        for address in addresses:
            if _is_usable_ipv4(address):
                candidates.append(address)
    except OSError:
        pass

    private_candidates = []
    public_candidates = []
    for address in candidates:
        ip = ip_address(address)
        if ip.is_private:
            private_candidates.append(address)
        else:
            public_candidates.append(address)

    if private_candidates:
        return private_candidates[0]

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            routed_ip = sock.getsockname()[0]
            if _is_usable_ipv4(routed_ip):
                return routed_ip
    except OSError:
        pass

    if public_candidates:
        return public_candidates[0]
    return "127.0.0.1"
