"""Windows 环境检查脚本。

这不是业务入口，而是给跨设备部署时快速排查 Python/依赖问题用的。
如果另一台电脑运行 client.py 或 server.py 报错，可以先运行本文件。
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atpclaw.bootstrap import build_dependency_help_message, ensure_vendor, runtime_environment_report


def try_import(module_name: str) -> dict[str, str]:
    """尝试导入模块，并把结果整理成可读文本。"""
    try:
        importlib.import_module(module_name)
        return {"module": module_name, "ok": "true", "detail": "导入成功"}
    except Exception as error:  # noqa: BLE001
        return {"module": module_name, "ok": "false", "detail": repr(error)}


def main() -> int:
    """执行环境检查。"""
    ensure_vendor()
    report = runtime_environment_report()
    checks = [
        try_import("cffi"),
        try_import("cryptography"),
        try_import("atpclaw.crypto_utils"),
    ]

    print("=" * 72)
    print("ATPClaw 环境检查结果")
    print("=" * 72)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if report.get("using_project_venv"):
        print()
        print("提醒：当前正在使用项目目录里的 .venv。")
        print("如果这是从另一台电脑直接压缩拷过来的环境，请在 PyCharm 里改用本机安装的 Python 3.14。")
    print()
    print("模块导入检查：")
    print(json.dumps(checks, indent=2, ensure_ascii=False))

    failed = [item for item in checks if item["ok"] != "true"]
    if failed:
        print()
        print(build_dependency_help_message())
        return 1

    print()
    print("当前环境检查通过，可以继续运行 client.py 或 server.py。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
