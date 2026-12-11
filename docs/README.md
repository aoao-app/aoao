# aoao 文档

- [协议草案 Draft 00](protocol-00.md)——线格式、身份、事件、房间、同步、邀请和状态机。
- [协议测试向量](vectors-00.txt)——由 `ao-vectors` 生成，不建议手工修改。
- [文档许可证](LICENSE)——Creative Commons Attribution 4.0。

## 推荐阅读

协议：

1. 第 1 节：目标与角色
2. 第 2–5 节：传输、身份、编码和事件
3. 第 6–8 节：条约、固化和同步
4. 第 10–12 节：邀请、直接聊天和状态机
5. 第 16 节：已知缺口与落地状态

实现：

1. `crates/ao-core/src/lib.rs`
2. `crates/ao-runtime/src/ap_core.rs`
3. `crates/ao-runtime/src/client.rs`
4. `crates/ao-storage/src/lib.rs`
5. `crates/ao-client-core/src/client.rs`
6. `crates/ao-client-native/src/worker.rs`
7. `crates/ao-client-desktop/src/main.rs`

修改协议线格式时，应同步更新核心类型、向量生成器、向量文件、规范及相关测试。
