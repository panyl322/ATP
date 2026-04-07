# ATPClaw

ATPClaw 是一个面向 Windows 家庭级小规模场景的 ATP 适配原型。  
它保留了 ATP 的核心思路：发现、认证、签名、安全通信、多客户端接入，同时把实现范围压缩到你当前能实际部署和验证的家庭级环境里。

当前推荐的实际入口只有两个：
- 服务端运行 [server.py](C:/project/ATPclaw/atpclaw/server.py)
- 客户端运行 [client.py](C:/project/ATPclaw/atpclaw/client.py)

## 当前已实现的核心能力

- 三类交互
  - `request/response`
  - `message`
  - `event/subscription`
- 家庭级发现
  - UDP 广播发现服务端
  - HTTP 能力与发现材料查询
  - 服务端自动刷新当前 IP
  - 客户端自动修正服务器地址
- 家庭级认证
  - Ed25519 消息签名
  - 本地化 ATS / ATK 材料发布
  - 白名单、SID 绑定、动作授权
- 恶意环境防护
  - 时间戳 + Nonce 防重放
  - 签名校验
  - 危险语义拦截
  - 重复 Payload 限流
  - 连接频控
  - bootstrap 阶段频控
  - 接入码 + bootstrap token 双阶段校验
- 第三方模型适配
  - 当前默认接入阿里云千问 `qwen_bailian`

## 文档

- 项目结构和模块说明见 [项目框架介绍.md](C:/project/ATPclaw/项目框架介绍.md)
- 日常使用步骤见 [完整操作流程使用说明.md](C:/project/ATPclaw/完整操作流程使用说明.md)

## 说明

- 这个项目定位是“家庭级 ATP 适配原型”，不是完整公网 ATP 基础设施。
- 发现层采用 UDP 广播 + HTTP 材料发布，作为家庭局域网场景下对 DNS/SVCB 的本地替代。
- 认证层采用本地化 ATS/ATK 材料发布，作为家庭无公网 DNS/CA 场景下的可落地替代。
