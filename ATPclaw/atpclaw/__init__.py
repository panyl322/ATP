"""ATPClaw 核心包。

当前项目保留的主干模块如下：

- `server`：服务端 HTTPS 接口、ATP 三类交互与安全控制
- `client`：客户端配对、请求发送与研究验证菜单
- `deploy`：服务端初始化、远程配对模板、自动注册辅助逻辑
- `security`：白名单、SID、验签、防重放、限流与恶意环境防护
- `models`：ATP 消息模型
- `crypto_utils`：签名、验签、证书与 ATK 材料构造
- `discovery`：家庭级 UDP 广播发现
- `provider`：第三方模型适配层
"""

__all__ = [
    "client",
    "config",
    "crypto_utils",
    "deploy",
    "discovery",
    "models",
    "provider",
    "security",
    "server",
    "windows",
]
