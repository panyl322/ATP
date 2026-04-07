"""配置文件与 JSON 文件读写工具。

这个模块尽量保持“无业务逻辑”，专门处理：

- 项目根目录定位
- 路径解析
- JSON / JSONL 读写
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent


def project_root() -> Path:
    """返回仓库根目录。"""
    return ROOT_DIR


def ensure_parent(path: Path) -> None:
    """在写文件前确保父目录已经存在。"""
    path.parent.mkdir(parents=True, exist_ok=True)


def resolve_path(base_dir: Path, raw: str | Path) -> Path:
    """把相对路径解析为绝对路径。

    规则：
    - 如果传入的是绝对路径，直接返回
    - 如果传入的是相对路径，则相对于 `base_dir` 解析
    """
    path = Path(raw)
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()


def read_json(path: Path, default: Any) -> Any:
    """读取 JSON 文件；不存在时返回默认值。"""
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path, data: Any) -> None:
    """把对象按 UTF-8 JSON 格式写入文件。"""
    ensure_parent(path)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)


def append_jsonl(path: Path, data: dict[str, Any]) -> None:
    """向 JSONL 日志文件追加一条记录。"""
    ensure_parent(path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(data, ensure_ascii=False) + "\n")
