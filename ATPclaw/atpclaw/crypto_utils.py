"""密码学相关工具函数。

本模块负责三类能力：

- 规范化 JSON，保证签名输入稳定
- 生成 / 加载 Ed25519 密钥并完成签名验签
- 生成服务端 HTTPS 自签名证书
"""

from __future__ import annotations

import base64
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .bootstrap import build_dependency_help_message, ensure_vendor

ensure_vendor()

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    from cryptography.x509.oid import NameOID
except ModuleNotFoundError as error:
    # 这个项目把依赖直接打包在 vendor 目录里，因此最常见的问题不是“少装了包”，
    # 而是另一台电脑使用了不同版本的 Python，导致二进制扩展无法匹配。
    # 这里抛出更友好的中文说明，方便用户直接按提示修环境。
    raise RuntimeError(build_dependency_help_message(error)) from error

from .config import ensure_parent


def canonical_json(data: dict[str, Any]) -> str:
    """把字典转换成稳定顺序的 JSON 字符串。

    这样同一条消息在不同机器上得到的签名输入一致，
    否则字段顺序变化会导致验签失败。
    """
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sha256_text(text: str) -> str:
    """计算文本的 SHA-256 十六进制摘要。"""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(text.encode("utf-8"))
    return digest.finalize().hex()


def generate_ed25519_keypair(private_key_path: Path, public_key_path: Path) -> None:
    """生成一对 Ed25519 密钥。

    如果目标文件已经存在，就直接复用，避免误覆盖已有身份。
    """
    if private_key_path.exists() and public_key_path.exists():
        return
    ensure_parent(private_key_path)
    ensure_parent(public_key_path)
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_key_path.write_bytes(private_bytes)
    public_key_path.write_bytes(public_bytes)


def load_private_key(path: Path) -> ed25519.Ed25519PrivateKey:
    """从 PEM 文件加载 Ed25519 私钥。"""
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_public_key(path: Path) -> ed25519.Ed25519PublicKey:
    """从 PEM 文件加载 Ed25519 公钥。"""
    return serialization.load_pem_public_key(path.read_bytes())


def public_key_bytes(path: Path) -> bytes:
    """把 PEM 公钥转成原始 SubjectPublicKeyInfo DER 字节。"""
    public_key = load_public_key(path)
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def build_atk_record(public_key_path: Path, key_id: str) -> dict[str, Any]:
    """生成一个家庭级本地 ATK 材料描述。

    ATP 草案里的 ATK 原本依赖 DNS TXT 发布。
    当前家庭级原型没有公网 DNS，因此这里把等价材料同时做成：
    - 可读 JSON 结构
    - ATP 风格 record 文本
    """
    encoded_key = base64.b64encode(public_key_bytes(public_key_path)).decode("ascii")
    return {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key_pem": public_key_path.read_text(encoding="utf-8"),
        "record": f'v=atp1 k=ed25519 p={encoded_key}',
    }


def sign_payload(
    payload: dict[str, Any],
    private_key_path: Path,
    *,
    key_id: str = "default.atk._atp.home-atp.local",
    algorithm: str = "ed25519",
    headers: list[str] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """对消息内容做 Ed25519 签名，并返回 ATP 风格签名信封。"""
    private_key = load_private_key(private_key_path)
    signature = private_key.sign(canonical_json(payload).encode("utf-8"))
    return {
        "key_id": key_id,
        "algorithm": algorithm,
        "headers": headers or sorted(payload.keys()),
        "timestamp": created_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "value": base64.b64encode(signature).decode("ascii"),
    }


def _extract_signature_value(signature: dict[str, Any] | str) -> str:
    """兼容旧字符串签名和新签名信封，提取真正的 Base64 签名值。"""
    if isinstance(signature, str):
        return signature
    if isinstance(signature, dict):
        return str(signature.get("value") or signature.get("signature") or "")
    return ""


def verify_payload(
    payload: dict[str, Any],
    signature: dict[str, Any] | str,
    public_key_path: Path,
) -> bool:
    """使用公钥验证签名是否匹配。"""
    try:
        signature_value = _extract_signature_value(signature)
        if not signature_value:
            return False
        public_key = load_public_key(public_key_path)
        public_key.verify(
            base64.b64decode(signature_value.encode("ascii")),
            canonical_json(payload).encode("utf-8"),
        )
        return True
    except Exception:
        return False


def certificate_fingerprint_sha256(cert_path: Path) -> str:
    """读取 PEM 证书并返回 SHA-256 指纹。"""
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return certificate.fingerprint(hashes.SHA256()).hex()


def generate_self_signed_certificate(
    *,
    common_name: str,
    cert_path: Path,
    key_path: Path,
    extra_hosts: list[str] | None = None,
    force: bool = False,
) -> None:
    """生成服务端 HTTPS 用的自签名证书。

    这里的证书只用于研究型部署：
    - 便于先把 ATP 传输链路跑通
    - 客户端通过复制 CA 文件来信任服务端
    """
    # 当服务器公网 IP / 局域网 IP 发生变化时，需要允许外层强制重建证书；
    # 否则旧证书里的主机名与新地址不匹配，客户端会因为 TLS 校验失败而拒绝连接。
    if not force and cert_path.exists() and key_path.exists():
        return

    ensure_parent(cert_path)
    ensure_parent(key_path)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ATPClaw"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    # 证书里同时写入主机名和额外 IP/域名，减少客户端连接时的名称不匹配。
    subject_alt_names: list[x509.GeneralName] = [x509.DNSName(common_name)]
    for host in extra_hosts or []:
        try:
            subject_alt_names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            subject_alt_names.append(x509.DNSName(host))

    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(subject_alt_names), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
