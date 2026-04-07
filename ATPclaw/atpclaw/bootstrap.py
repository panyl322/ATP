"""项目启动辅助逻辑。

当前主要负责两件事：
1. 把仓库内自带的 `vendor` 目录加入 `sys.path`。
2. 在跨机器部署时，给出 Python 版本与二进制依赖是否匹配的诊断信息。
"""

from __future__ import annotations

import platform
import sys
from pathlib import Path
from typing import Any


def ensure_vendor() -> Path:
    """确保仓库内置依赖目录可被 Python 导入。"""
    root = Path(__file__).resolve().parent.parent
    vendor = root / "vendor"
    if vendor.exists() and str(vendor) not in sys.path:
        sys.path.insert(0, str(vendor))
    return vendor


def runtime_environment_report() -> dict[str, Any]:
    """收集当前解释器与 vendored 依赖的兼容性信息。"""
    root = Path(__file__).resolve().parent.parent
    vendor = root / "vendor"
    project_venv = root / ".venv"
    executable = Path(sys.executable).resolve()
    py_tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    machine = platform.machine().lower()
    if "64" in machine or machine == "amd64":
        platform_tag = "win_amd64"
    else:
        platform_tag = "win32"

    expected_backend = vendor / f"_cffi_backend.{py_tag}-{platform_tag}.pyd"
    available_backends = sorted(path.name for path in vendor.glob("_cffi_backend*.pyd"))
    return {
        "python_executable": str(executable),
        "python_version": platform.python_version(),
        "python_tag": py_tag,
        "python_architecture": platform.architecture()[0],
        "project_venv_dir": str(project_venv),
        "project_venv_exists": project_venv.exists(),
        "using_project_venv": project_venv.exists() and project_venv in executable.parents,
        "vendor_dir": str(vendor),
        "vendor_exists": vendor.exists(),
        "expected_cffi_backend": str(expected_backend),
        "expected_cffi_backend_exists": expected_backend.exists(),
        "available_cffi_backends": available_backends,
    }


def build_dependency_help_message(error: Exception | None = None) -> str:
    """生成给终端用户看的中文依赖修复说明。"""
    report = runtime_environment_report()
    lines = [
        "当前机器的 Python 环境和项目依赖不匹配，导致 cryptography 无法加载。",
        f"当前 Python: {report['python_version']} ({report['python_architecture']})",
        f"当前解释器: {report['python_executable']}",
        f"期望的 _cffi_backend: {report['expected_cffi_backend']}",
        f"当前 vendor 中已有的 backend: {report['available_cffi_backends'] or '无'}",
        "",
        "最稳妥的修复办法：",
        "1. 在这台电脑安装 Python 3.14 64位。",
        "2. 在 PyCharm 里把项目解释器切换到这套 Python 3.14。",
        "3. 如果项目里有旧 vendor 目录，先移开或删除，避免旧二进制依赖抢占导入。",
        "4. 再重新运行 client.py 或 server.py。",
        "",
        "如果这台电脑已经有 Python 3.14，也可以直接把依赖装到这台电脑自己的环境里：",
        "python -m pip install --user cryptography==46.0.6 cffi pycparser",
    ]
    if report["using_project_venv"]:
        lines.extend(
            [
                "",
                "额外提醒：当前解释器来自项目目录里的 .venv。",
                "如果这是从别的电脑直接压缩拷过来的 .venv，请不要继续用它。",
                "请在 PyCharm 里切换到本机安装的 Python 3.14，而不是项目自带的 .venv。",
            ]
        )
    if error is not None:
        lines.extend(["", f"原始错误: {error!r}"])
    return "\n".join(lines)
