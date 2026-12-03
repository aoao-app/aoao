# aoao

aoao 是一个去中心化的即时通信平台。没有中心服务器，身份与聊天记录由每个人自行保管。

消息经可替换的接入点转发；接入点可自行部署，亦可随时更换，更换不影响身份，也不使既有历史失效。

## 依赖

密码学与传输不自行实现，复用以下组件：

- [iroh](https://github.com/n0-computer/iroh) — QUIC 传输、打洞与中继（MIT OR Apache-2.0）
- [OpenMLS](https://github.com/openmls/openmls) — RFC 9420 消息层安全，群聊与单聊的端到端加密（MIT OR Apache-2.0）
- 客户端计划使用 [Tauri 2](https://tauri.app)（Apache-2.0 OR MIT）

同步（RBSR）、事件日志、条约与固化规则为自有实现，见 [docs/protocol-00.md](docs/protocol-00.md)。

## 许可证

代码 Apache-2.0（[LICENSE](LICENSE)）。
