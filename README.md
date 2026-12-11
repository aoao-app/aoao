# aoao

去中心化即时通信基础设施。身份和设备密钥由用户保管，接入点负责投递、暂存、同步与固化；接入点可替换，不影响身份或历史。

## 核心分层

```text
Tauri / Vue
    ↓ 语义化 IPC
ao-client-core          平台无关的客户端协议与状态
    ↓ host trait
ao-client-native        SQLite、密钥库、网络与工作线程
    ↓ HTTP / iroh QUIC
ao-ap / ao-runtime      接入点与房间同步
    ↓
ao-storage              接入点持久化
ao-core                 线格式、签名、事件、Merkle、条约
```

- 传输：iroh/QUIC，或用于测试的 TCP。
- 加密：Ed25519 身份；OpenMLS / RFC 9420 房间与会话加密。
- 同步：RBSR 差集同步、append-only 日志和 checkpoint。
- 存储：原生客户端和接入点均使用 SQLite。
- 入口：接入点可以通过 UDP/QUIC 或反向代理后的 HTTP 提供服务。

协议细节见 [docs/protocol-00.md](docs/protocol-00.md)，跨实现向量见 [docs/vectors-00.txt](docs/vectors-00.txt)。

## 工作区

| 模块 | 内容 |
| --- | --- |
| `ao-core` | 协议对象、确定性 CBOR、签名、日志、Merkle、条约与凭证 |
| `ao-runtime` | 接入点、客户端、HTTP、room sync 和网络运行时 |
| `ao-storage` | 接入点持久化接口与 SQLite 后端 |
| `ao-transport` | iroh/QUIC 端点与长度前缀帧 |
| `ao-mls` | OpenMLS 房间和会话封装 |
| `ao-client-core` | 平台无关客户端行为 |
| `ao-client-native` | SQLite、文件密钥库、网络传输与工作线程 |
| `ao-client-memory` | 内存主机和集成场景 |
| `ao-client-cli` | 命令行客户端 |
| `ao-client-desktop` | Windows Tauri 外壳与 Vue 前端 |
| `ao-ap` | 接入点可执行程序 |
| `ao-check` / `ao-netcheck` | 真实接入点验收与 QUIC 连通性检查 |
| `ao-vectors` | 协议测试向量生成器 |

根 `Cargo.toml` 管理 Rust workspace。桌面 crate 因 Tauri/WebView2 平台依赖被独立排除。

## 入口

- 接入点：[`crates/ao-ap/src/main.rs`](crates/ao-ap/src/main.rs)
- 命令行：[`crates/ao-client-cli/src/main.rs`](crates/ao-client-cli/src/main.rs)
- 桌面后端：[`crates/ao-client-desktop/src/main.rs`](crates/ao-client-desktop/src/main.rs)
- 桌面前端：[`crates/ao-client-desktop/frontend/src/main.js`](crates/ao-client-desktop/frontend/src/main.js)
- 协议入口：[`crates/ao-core/src/lib.rs`](crates/ao-core/src/lib.rs)
- 客户端入口：[`crates/ao-client-core/src/lib.rs`](crates/ao-client-core/src/lib.rs)

接入点配置示例见 [`files/ap.toml`](files/ap.toml)；完整部署参数见 [`crates/ao-ap/src/main.rs`](crates/ao-ap/src/main.rs)。

## 构建与运行

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

运行接入点：

```bash
cargo run -p ao-ap -- --config files/ap.toml
```

运行 CLI：

```bash
cargo run -p ao-client-cli -- address
cargo run -p ao-client-cli -- profile set "Alice"
cargo run -p ao-client-cli -- room ls
```

生成协议向量：

```bash
cargo run -q -p ao-vectors > docs/vectors-00.txt
```

Docker：

```bash
docker compose up --build
```

桌面前端：

```bash
cd crates/ao-client-desktop/frontend
npm ci
npm run build
```

## 部署与文档

- Docker 镜像：[`Dockerfile`](Dockerfile)
- Compose 示例：[`docker-compose.yml`](docker-compose.yml)
- Helm chart：[`charts/aoao`](charts/aoao)
- 文档索引：[`docs/README.md`](docs/README.md)
- CI：[`.github/workflows`](.github/workflows)

## 许可证

代码使用 Apache-2.0，协议文档使用 CC BY 4.0；详见 [LICENSE](LICENSE) 和 [docs/LICENSE](docs/LICENSE)。
