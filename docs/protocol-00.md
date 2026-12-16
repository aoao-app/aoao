# aoao 协议 — 草案 00

状态：草案（Draft 00），随实现同步演进；部分实现仍需独立互操作验证。
文档日期：2026-12-11
许可：CC BY 4.0（见同目录 LICENSE）。
适用范围：本文只规定线格式、状态机与错误语义；部署、容量与治理不在本文范围。

约定：

  MUST / MUST NOT / SHOULD / MAY 按 RFC 2119 解释。
  CDDL 按 RFC 8610 解释。
  CBOR 按 RFC 8949 解释，确定性编码见 §4.1。
  MLS 按 RFC 9420 解释，架构角色见 RFC 9750。

本文尚未覆盖（草案待补）：

  - 跨房间的转发（forward）语义
  - 通知与推送载荷格式
  - 多设备之间的密钥同步细节
  - 事件与房间/会话作用域的签名绑定（§16 G1）
  - 确定性线性化算法（§16 G10）
  - 邀请 token 的跨接入点状态机（§16 G5）

---

## 1. 引言

### 1.1 设计目标

  1. 数据面对等：任何成员都能独立验证每条消息，不依赖中心。
  2. 消息不在中心持久存储：不存在唯一历史库，持久副本可替代、可撤回。
  3. 治理面单主：房间是创建者的虚拟私产，政策与成员由 owner 单方面决定。
  4. 复用成熟件：传输用 iroh，加密用 MLS，同步用 RBSR，不自造。
  5. 接入点零准入、自由组网：不保证全局可达；成员靠可更换的接入点消除对第三方的依赖。

### 1.2 非目标

  - 万人级房间
  - 强一致的共享状态
  - 平台侧内容审计、搜索、DLP
  - 无邀请的公开发现（没有全局目录）
  - 全局可达性保证（不同子网之间不通是常态，不是故障）
  - 音视频

### 1.3 术语

  事件（event）        一条签名的、只追加的记录，是协议的公开历史单位。
  凭证（credential）   私密关系的持有证明（归属声明、迁移指针），不进日志、不同步。
  日志（log）          单个 writer 的事件序列，按 seq 单调递增。
  房间（room）         由一份创世条约定义的对象，包含成员、接入点与政策。
  会话（session）      两人之间的单聊对象，没有条约，固定三个接入点。
  成员（member）       身份持有者；其端点称主权节点，持有身份密钥与本地日志。不要求常驻。
  接入点（access point） 网络级设施，ap1 地址，独立于成员身份；承载房间、盖章、暂存。
  归属（home AP）      成员与接入点之间的归属关系，由成员签名的私有凭证表示。
  建交（peer）         两个接入点之间的双边关系，允许代投与可达性查询。
  子网（mesh）         建交图的一个连通分量。协议不定义全局邦联。
  推送网关             唤醒移动端的设施，只携带「某端点有新数据」。传输设施，非协议实体。
  finalize            接入点对一条事件盖的确认章。
  固化（solidify）     一条事件获得 quorum 个 finalize 后的状态。
  暂定（tentative）    未达 quorum 的线性化结果，可能重排。
  checkpoint           节点对自己日志的 (tree_size, root) 签名声明。

### 1.4 角色与权力边界

  协议实体只有两个：成员与接入点。推送网关是传输设施，不签名、不进状态机，
  协议只能引用、不能验证，也不得被引用为可用性依赖。不存在中继角色。

  接入点零准入：任何人可创建，不需要批准，不存在「邦联成员」身份。
  接入点之间通过建交自由组网，形成若干互不相通的子网；协议不保证全局可达性。

  数据面（消息、历史、验证）无单点；治理面（政策、成员、邀请）单点为 owner。
  owner 不可罢免，只能自行交接或归档。成员救济为退出与 fork。

---

## 2. 传输层

### 2.1 端点

  每个端点由一个 Ed25519 公钥标识（32 字节），称为 endpoint id。
  地址来自端点提示（endpoint_hint）：{id, addrs, http, issued_at, expires_at, retention?, sig}，
  retention 为接入点公告的投递保留期（秒），缺省表示未公告；客户端据此提示「消息可能在
  AP 侧过期」。
  自签、可过期，只经关系渠道（名片、ap_peer、迁移指针）分发；不存在全局发现服务。

  MUST NOT 把 endpoint id 与任何域名或 IP 绑定为身份。域名与地址只出现在
  端点提示里，且不参与验证；提示过期即失效，id-only 不可达是合法终态（0x15）。

### 2.2 连接

  连接有两种承载：QUIC（UDP，用端点提示里的 addrs）与明文 HTTP（用提示里的
  http URL，TLS 由前置 HTTPS 反向代理终止）。两者携带同一套 §2.4 帧。
  QUIC 连接为 TLS 1.3，双向认证基于 endpoint id（RFC 7250 raw public key）；
  所有连接端到端加密。

  QUIC 承载上有一个地址观测请求：对端回以它在该连接上看到的源地址（UDP 映射），
  只用于打洞，不参与身份验证。HTTP 承载是 TCP，无法观测 UDP 映射，不提供该请求。

### 2.2.1 HTTP 持有证明

  HTTP 承载没有 TLS 层的设备身份，因此 MUST 使用持有证明；否则设备证书只是一枚
  可复制的 bearer 凭证，任何拿到其字节的人都能以该设备身份发帧。

  三种帧（§2.4 普通帧，不进日志）：

    CHALLENGE(17)   nonce（32 字节）、expires_at、ap_time、ap_id、sig；一次性，默认 30 秒。
                    sig 由 AP 身份密钥签 canonical(0..3)，客户端 MUST 验签并核对 ap_id，
                    否则 HTTP 承载下前置代理可以冒充接入点（§16 G12）
    TICKET(18)      ticket_id（16 字节）、device_pub、expires_at、ap_id、AP 签名；默认 300 秒
    PROOF(19)       domain、ref_kind（0=nonce，1=ticket）、ref、timestamp、body_hash、设备签名

  domain 固定为 "ao/http-possession/v1"。签名覆盖 PROOF 的 canonical(0..4)。

  首次（两个往返）：

    POST [HELLO]                        → CHALLENGE
    POST [HELLO][PROOF(nonce)][业务帧]   → TICKET + 业务回复

  后续（一个往返）：

    POST [HELLO][PROOF(ticket)][TICKET][业务帧] → 业务回复

  body_hash 为 PROOF 之后所有帧的原始编码字节（§2.4 的 u32 长度前缀拼接）的 SHA-256，
  包含 TICKET 与业务帧；篡改任一帧即失败。

  校验顺序：证书结构、签名与时间窗（§3.2，不含 endpoint 绑定）→ PROOF 的域、引用、
  时间戳（与 AP 时钟偏差不超过 ±120 秒）、body_hash 与签名 → 业务帧。
  任一失败 MUST 拒绝，不降级为警告。票据过期或无效返回 0x1A，客户端重新挑战。
  票据不是 bearer：每次请求仍需 PROOF，代理看到票据也无法冒用。

  QUIC 承载不使用本机制；收到 PROOF 按未知帧处理（0x13）。

### 2.3 应用协议（ALPN）

  本协议占用三个 ALPN：

    ao/room/0     房间事件同步与投递
    ao/session/0  单聊
    ao/blob/0     媒体对象传输

  未知 ALPN 必须拒绝握手，不做降级。

### 2.4 消息帧

  每个 ALPN 上的帧为：u32 长度（网络字节序）+ CBOR 载荷。
  长度上限 8 MiB；超过即断开，不截断。

  媒体对象帧（§9.3）：对象按分片传输，地址与总长在每一片上都带。

    32  BLOB_PUT    = { 0: hash32, 1: bstr chunk, 2: uint offset, 3: uint total,
                        4: bool last }
                      ; 对象地址 + 这一片的密文 + 片在对象内的偏移 + 对象总长
    33  BLOB_GET    = { 0: hash32, 1: uint offset }
                      ; 取该偏移处的一片
    34  BLOB_REPLY  = { 0: hash32, 1: bstr chunk, 2: uint offset, 3: uint total,
                        4: bool last }
                      ; GET：偏移处的密文片；PUT：地址与片坐标回显，1 为空

  一片的密文上限 BLOB_CHUNK_BYTES = 8 MiB − 74 字节。74 是该帧的 CBOR 包封
  开销的精确值：外层 {0: kind, 1: bstr body} 10 字节（map 头 1、键 1、kind 取
  最短编码 2、键 1、body 长度头 5），body map 的固定键 64 字节（map 头 1、
  hash32 键+头+值 35、chunk 键+头 6、offset 与 total 各 1+9、last 1+1）。
  取最坏情形（offset/total 占满 8 字节）算，故任何合法片都不会超过 8 MiB；
  实现 MUST 用这个值切分，不得用估计值。

  offset MUST 从 0 起、按片长递增且无空洞；total 在整对象的每一片上 MUST 相同；
  last MUST 恰为「offset + 片长 = total」。接收方按 offset 拼装：
  - 重复 offset 幂等：字节与已拼装部分相同则接受且不追加；
  - offset 大于已拼装长度（空洞）、小于已拼装长度而字节不同、total 中途改变、
    片越过 total、last 与长度不符，一律拒绝 0x1b BLOB_CHUNK_GAP，且不落任何字节；
  - offset 为 0 表示重新开始（连接中断后从头重传），已拼装的部分被丢弃。
  接入点 MUST 只在 last 片到达时整对象落库，此前不得可读——半截上传不产生对象。

  请求 GET 未知地址时接入点返回 0x14 BLOB_HASH_MISMATCH；请求的 offset 超过
  已存对象长度时返回 0x1b。PUT 同一地址不覆盖已存字节（首个写入者胜）：地址是
  内容定义的，正在读取的成员不能被换掉。total 超过 64 MiB 的对象 MUST 被拒绝
  （0x11 QUOTA_EXCEEDED）。
  接入点无法校验地址——地址是明文的 BLAKE3，存的是密文——校验只能由取数方做，
  且 MUST 在整对象拼装完成后只做一次 BLAKE3（§9.3）。
  三个帧与普通帧一样走 §2.2 的 HTTP 入口，也走 ao/blob/0 的 QUIC 流。

  typing 帧（§5.6）：

    35  TYPING       = { 0: bstr typing_signal, 1: [* pubkey] to }
    36  TYPING_STOP  = 同 35 的结构，含义为「停止输入」
    37  TYPING_ACK   = {}      ; 接入点已为收件人排队；拒绝走 ERROR

  字段 0 是 §5.6 的 typing_signal 的 canonical 字节，字段 1 是收件人身份列表。
  收件人必须显式给出：单聊的 scope 是 session_id，由双方身份哈希而成，接入点
  无法反推成员。房间的 scope 是 room_id，但接入点只能在本接入点已持有该房间时
  按条约校验发送者与每个收件人都是成员（否则 0x07）；未持有的 scope 无从校验，
  按字段 1 的收件人列表排队，与单聊同一信任模型。scope 是 32 字节的哈希，
  接入点无法区分 room_id 与 session_id，因此不能对未知 scope 一律拒绝——那会
  把单聊的瞬时信号全部挡掉。

  三个帧都不进日志、不落库、不进 journal：接入点只在内存里为每个收件人排一条
  信号，收件人下一次 PULL 或 ROOM_PULL 时随 PullReply 的字段 1 取走，取走即消费；
  超过 TTL（30 秒）或队列上限即丢弃。同一 (scope, 发送者) 只保留最新一条，
  连续击键不会把队列填满。

---

## 3. 身份

### 3.1 主密钥与地址

  主身份密钥为 Ed25519，离线保管，只用于签发设备证书与轮换。
  地址为公钥的 bech32 编码，HRP 为 "ao"，长度固定 61 字符。

    ao1q...（32 字节 + 校验和）

  MUST 在展示地址时同时展示指纹片段（公钥前 4 字节的 hex），用于口头比对。

### 3.2 设备证书

  device_cert = {
    0: pubkey,      ; identity_pub
    1: pubkey,      ; device_pub
    2: uint,        ; scope（保留，当前为 0）
    3: timestamp,   ; not_before
    4: timestamp,   ; not_after
    5: signature,   ; 由 identity 私钥签 canonical(0..4)
  }

  设备证书随每次握手声明一起发送。对端验证：
    1. 证书签名有效
    2. 当前时间在 [not_before, not_after] 内
    3. 端点绑定：证书的 device_pub 或 identity_pub 等于握手的 endpoint id

  第 3 条有两种合法形态：成员设备的 endpoint id 就是设备密钥（device_pub）；
  接入点的 endpoint id 是 ap_id（identity_pub），其 finalize 事件由派生的设备
  密钥签名，因此不能用 device_pub 绑定。两种形态都必须命中，没有第三种。

  任一失败即拒绝连接，不降级为"仅警告"。

  HTTP 承载没有 endpoint id：第 3 条由 §2.2.1 的 PROOF 替代，PROOF 的签名公钥必须等于
  device_pub。QUIC 承载不变。

  证书只做「绑定 + 验签」，不是设备注册表：它证明的是「device_pub 由 identity_pub
  签发」，除此之外不携带设备清单、设备状态或账号级索引。设备枚举的作用域是房间
  ——某身份在某房间里有哪些设备，只由该房间日志的 kind=24 device_add 给出（§5.2），
  跨房间合并成列表不属协议能力。

### 3.3 轮换

  rotation = {
    0: pubkey,      ; old_identity
    1: pubkey,      ; new_identity
    2: uint,        ; effective_epoch
    3: signature,   ; old 签 canonical(0..2)
    4: signature,   ; new 签 canonical(0..2)  —— 双向确认，防止单向劫持
  }

  轮换后旧公钥的历史仍有效：旧事件由旧公钥签名，验证不依赖新公钥。
  客户端 MUST 保留旧公钥到新公钥的映射，直到该房间归档。

### 3.4 丢失

  主密钥丢失即身份丢失。协议不提供恢复、代管、申诉。
  助记词备份是客户端职责，不在协议层。

### 3.5 profile

  profile 是自签名对象，不是事件：整体替换、不进日志、不同步，只随
  join_request（§10.4）或 contact_card 字段 9（§11.1）分发，也可按关系直接交换。

  profile = {
    0: uint,          ; version
    1: pubkey,        ; member
    2: tstr,          ; display_name，≤64 字节
    3: avatar,        ; 可选
    4: [* org_claim],
    5: timestamp,     ; updated_at
    6: signature,     ; member 签 canonical(0..5)
  }

  avatar = {
    0: hash32,        ; object_hash = BLAKE3(明文)，按 §9 取数
    1: tstr,          ; mime
    2: uint,          ; size：MUST ≤ 256 KiB
  }

  avatar 的对象走 §9 的媒体通道，但引用里没有 manifest 与 key_blob（只有
  object_hash、mime、size），密钥无法随引用传输，故由 owner 的 member 公钥与
  object_hash 确定性派生：

    key = BLAKE3("aoao avatar key" || member || object_hash)

  member 与 object_hash 都在 profile 里，读者据此派生密钥并解封；一个对象因此
  只上传一次即可服务所有联系人——§9.3 的地址首写胜出，按收件人分别派生密钥会在
  同一地址上互相冲突。派生输入都是公开值，性质同 §9.2 的单聊封装：只让对象存储
  （含 OSS）看到不透明字节，不构成对能读到该 profile 的一方的保密。
  上传 MUST 落到 owner 名片 home_ap_endpoints（§11.1）所列的接入点；取数方按该
  列表逐个 BLOB_GET，取到后 MUST 校验 BLAKE3(明文) = object_hash 且长度 = size，
  不符即丢弃该源。上传 MUST NOT 产生事件：头像是展示数据，不是日志条目，profile
  的整体替换是它唯一的更新路径。

  org_claim = {
    0: pubkey,        ; org，须是条约 org 列表（§6.1）中的公钥
    1: tstr,          ; 显示用组织名
    2: bstr,          ; org_attestation 的 canonical 字节
  }

  org_attestation = {
    0: uint, 1: pubkey member, 2: pubkey org,
    3: timestamp issued_at, 4: timestamp expires_at, 5: signature,
  }

  展示组织名时 MUST 区分「已验证 / 未验证」：只有 org_attestation 由条约中的
  组织公钥签名且未过期才可标已验证。域名（DNS TXT）是额外证据，不是身份。
  version 更大者胜出；同版本视为同一对象。未知 key 忽略。

---

## 4. 编码规则

### 4.1 确定性编码

  所有签名覆盖的结构 MUST 使用 CBOR 确定性编码（RFC 8949 §4.2）：

  - 最短长度的整数编码
  - 不使用 indefinite-length
  - map 的 key 按编码后字节序排序
  - 浮点禁用（本协议不使用浮点）

  违反确定性编码的结构 MUST 被拒绝，不做重新编码后接受。

### 4.2 字段规则

  所有结构用整数 key 的 CBOR map。
  MUST 忽略未知 key，MUST NOT 因未知 key 拒绝整个结构。
  已知 key 的类型不符时 MUST 拒绝。

  可选字段省略时不得写入 null；省略即不存在。

### 4.3 签名域

  记 canonical(X) 为 X 的确定性 CBOR 编码。

  每个结构各自定义签名字段的 key（事件为 key 7，treaty 为 key 9，profile 为 key 6，
  receipt 为 key 4；见各节）。签名字段不参与自身签名：

    sig = Ed25519_sign(sk, canonical(structure_without_sig_field))

  验证方重建 structure_without_sig_field，编码后验证。结构 MAY 在 sig key 之后
  携带扩展 key；「最后一个 key」不是签名字段的定义，签名字段由各结构指定。

  未知 key 参与签名：验证方 MUST 用收到的完整结构（去掉该结构的 sig 字段）重新编码后验签，
  MUST NOT 先丢弃未知 key 再验签 —— 否则任何带扩展字段的事件都会验签失败。

### 4.4 标识

  事件 ID：  id = SHA-256(canonical(event_without_sig))
  条约 ID：  room_id = SHA-256(canonical(genesis_treaty_without_sig,
                                       room_id 字段置 32 个零字节))
             —— 字段 1 不能包含它自己的哈希，故计算时先置零。
  对象 ID：  object_hash = BLAKE3(plaintext_bytes)   —— 媒体用 BLAKE3 验证流

  事件 ID 不包含签名，因为一条事件只应有一个 writer 的一个签名。

---

## 5. 事件与日志

### 5.1 事件结构

  event = {
    0: uint,           ; version = 1
    1: pubkey,         ; writer：设备公钥
    2: uint,           ; seq：该 writer 日志内单调递增，从 0 开始，不要求相邻
    3: [* event_ref],  ; parents：写入时已见的前驱
    4: uint,           ; kind
    5: bstr,           ; payload：kind 特定的 CBOR
    6: timestamp,      ; client_time：仅用于展示，禁止用于排序
    7: signature,      ; 设备签 canonical(0..6, 8..9)
    8: hash32,         ; scope：事件所属作用域（v1 新增）
    9: bstr,           ; device_cert：canonical 设备证书（v1 新增）
  }

  event_ref = {
    0: pubkey,         ; writer
    1: uint,           ; seq
  }

  scope 的取值不可由投递方改写，签名覆盖它，因此同一份事件字节不能跨作用域
  重放。规则：

    - 房间事件（kind 0–10、14–17、20、21、30、31）：room_id
    - 单聊事件（kind 0/1/2/4/5、22、23）：session_id
    - 接入点基础设施（kind 11 finalize、12 checkpoint）：所属 room_id
    - 接入点全局事件（kind 13 ap_announcement、18 ap_peer、19 ap_unpeer）：全零

  device_cert MUST 的 device_pub 等于 writer，identity_pub 由主身份密钥签名。
  事件验证 MUST 校验证书签名与 writer 绑定，但 MUST NOT 校验证书时间窗：
  历史事件在证书过期后仍须可验证；时间窗只是握手检查（§3.2）。

  parents 的语义：本事件写入时，writer 已在本地看到的其他 writer 的最新 seq。
  它构成因果边。MUST 只引用已存在于本地的引用。

### 5.2 kind

  0   content          应用消息：payload 为 §9.1 的 content 结构
                        {0: tstr 文本, 1: manifest, 2: key_blob, 3: forward_from, 4: quote}；
                        缺 key 1 时是纯文本。媒体落地之前的旧事件 payload 是原始 UTF-8 文本，
                        解码按文本处理。
                        回复引用（key 4）：`quote` 是一个 event_ref（writer + seq），指向本条
                        消息所回复的事件。它是可选提示，不是因果边（因果边仍是 §5.1 的
                        parents）；接收方只在本地日志里按 (writer, seq) 查这一行，查不到时
                        MUST 按「原消息不可用」降级展示，不得报错、不得因此丢弃正文、不得
                        阻断 pull。引用不改变作用域校验：房间内的引用自然落在同一 room_id，
                        跨作用域的引用查不到即降级。
                        转发（key 3）：转发件是一条**新事件**，由转发者签名，携带自己的
                        (writer, seq)；它 MUST NOT 复制原事件的签名、MUST NOT 携带原
                        event_id，只在 key 3 里带原发送者的显示名作为展示提示。该名字是
                        转发者自述，未被原发送者签名，不得作为身份或来源依据。
  1   proposal         MLS Proposal
  2   commit           MLS Commit + 条约修订（绑定，见 6.4）
  3   policy           条约修订（owner 签名）
  4   receipt          送达/已读回执（§5.6；房间内按 §8 以 kind 30 封装）
  5   retention_hint   发送方对保留期的期望
  6   invite_grant      邀请 token 的登记
  7   join_request      AP 本地的加入申请记录，不是事件、不进日志（申请人尚非成员，
                        不能写房间日志）；线格式见 §10.4
  8   join_approve      申请批准
  9   join_reject       申请拒绝 / 批准撤销
  10  invite_revoke     邀请撤销
  11  finalize          接入点盖章
  12  checkpoint        节点的 Merkle 根声明
  13  ap_announcement 接入点能力公告
  14  archive           房间归档
  15  transfer_owner    owner 交接
  16  leave             成员主动退出
  17  rotation          接入点换届提案 / 签名（见 §6.7）
  18  ap_peer           建交记录（可选写入接入点本地日志；信令本身见 §10.5）
  19  ap_unpeer         断交记录（同上）
  20  contact_card      设备名片（payload 为签名的 ContactCard），接收方验签后更新
                        联系人与其 ap_set；用于成员互加联系人与换 AP 后的地址同步
  21  room_welcome      房间欢迎（直投）：{room_id, treaty, aps, welcome}；被加入者据此
                        登记房间并加入 MLS 组（§8.3）
  22  session_offer     会话协商提名（直投，§11.1）：{session_id, proposer, responder,
                        ap_set(3), nonce, created_at}
  23  session_answer    会话协商确认（直投）：{session_id, nonce, accepted, reason,
                        ap_set, created_at}；reason 0=ok 1=无可达对 2=未含我方锚点 3=与既有会话冲突
  24  device_add        设备加入声明（identity 签名，进房间日志）：{device_pub,
                        device_cert, hint?, key_package?}；条约成员不变，用于枚举该身份的
                        设备（限本房间，见下方硬约束）与覆盖式移除（§16 G3）
  30  sealed            房间密文事件：payload 为 MLS PrivateMessage，明文是内层信封
                        {kind, body}，外层 kind 隐去真实类型（§8）
  31  commit            房间 MLS commit：现有成员拉取后合并，跟随 epoch 变更（§8.3）

  未知 kind MUST 被存储并转发（前向兼容），但 MUST NOT 被应用层解释。

  kind 24 的硬约束：它只用于「该身份在本房间的 leaf 公告与移除枚举」，不是设备目录。
  实现 MUST NOT 据此提供跨房间设备枚举接口或账号级设备列表——设备行的作用域永远等于
  单个 room_id，没有「把各房间 device_add 合并成账号设备表」这种协议能力（客户端把多个
  房间的结果并列展示是允许的，但每行的权威来源仍是某一 room_id 的 kind 24 行）。设备行
  由日志重建或落库缓存都可以，语义以日志为准：kind 24 事件是唯一权威，缓存行在日志缺失
  或验签失败时必须作废或重建。

### 5.3 日志

  每个 writer 只有一个设备级 seq 空间：单聊事件与房间事件共用，seq 单调递增，
  不要求相邻。任一通道的可见日志允许出现空洞——洞里是另一通道占用过的 seq。

  推送与存储 MUST 按 (writer, seq) 幂等接受，不因空洞拒收（SEQ_GAP 只作为
  客户端补齐请求的状态报告，不是 AP 拒收理由）；接入点的 writer 水位表示
  该 writer 已见到的最大 seq+1，单聊与房间事件都推进它。

  收到 seq 跳跃的引用时，先缓存跳跃事件，再用引用（parents）或后续 PULL
  补齐中间事件后应用；缺洞本身不阻断新事件。

  同一 (writer, seq) 出现不同内容的两个事件 = 该 writer 在分叉。
  检测到此情况的节点 MUST 停止应用该 writer 的新事件，并把证据广播给
  其他成员与接入点。

### 5.4 幂等

  客户端幂等键 = (writer, seq)。
  重发同一事件 MUST 被静默去重，不产生新状态变化。

### 5.6 receipt（kind=4）

  receipt_payload = {
    0: uint,          ; type：0 = delivered, 1 = read
    1: [* event_ref], ; 被确认的事件，至少一条
    2: timestamp,     ; at
    3: pubkey,        ; 可选：产生该回执的设备
    4: signature,     ; 发送设备签名 canonical(0..3)
  }

  送达与已读是持久事实，进日志（kind=4）；typing 是瞬时信号，不进日志、
  不签名、不存储，只作为连接上的瞬时消息：

    typing_signal = { 0: hash32 room_id, 1: pubkey member, 2: timestamp at }

  原因：typing 按击键频率产生，写进只追加日志会让每个成员复制大量无价值事件，
  并让「正在输入」比对话本身活得更久。

  线上形态是帧 35/36（§2.4）：typing_signal 作为字段 0，收件人身份列表作为
  字段 1，应答是帧 37 TYPING_ACK。接入点收到后只排进收件人的内存队列，不落库；
  收件人下一次 PULL 或 ROOM_PULL 从 PullReply 的字段 1 取走即消费，过期即丢弃。
  单聊投到对端当前 home AP，房间投到成员的接入点；两者都只走已建立的连接，
  不重放、不进 outbox。

  发送方按会话节流：同一会话 3 秒内最多一帧 TYPING；停止输入、切换会话或窗口
  失焦时发一条 TYPING_STOP。typing 发送失败不重试、不弹错——它是瞬时信号，
  丢了就等于用户少看了一眼提示。

  一条 receipt 可以覆盖多条事件（「已读到这里」），但 MUST 只引用该 writer
  已存在于本地的引用。multi-device 时 3 字段指明是哪台设备读的。

  实现约束（客户端）：

  - 不为每条入站事件写回执：待确认的 (scope, writer, seq) 先排队，每次最多 50 条
    合成一条 delivered；同一会话内两条 delivered 至少间隔 2 秒。事件按签名作用域
    （单聊 session_id、房间 room_id）分别成批，不跨会话合并。
  - 打开会话（界面已展示该会话）时写一条 read：按 writer 取该会话已展示的最新 seq，
    只引用本地存在的事件；已被上一条 read 水位覆盖的 writer 不再重复写。
  - 回执与普通事件走同一通道，接入点不需要新帧：单聊用 PUSH，房间用 ROOM_PUSH，
    且房间回执按 §8 以 kind 30 封装（内层 kind 4）。接入点只按成员身份与 kind 表
    校验，不解释 receipt 内容。
  - 接收方按 (scope, 回执类型, reader 身份) 维护每个 writer 的水位。水位即「已读到
    这里」：引用 (writer, seq) 抬高该 writer 的水位，不回退。
  - 验签失败、kind 非法或无法解码的 kind=4 MUST 被忽略，不得中断拉取；接收方也不得
    把回执当作已送达证明以外的任何权限依据。
  - 是否欠一条 delivered 由事件的**内容 kind** 决定：房间事件以 kind 30 封装，外层
    30 不是内容类型，MUST 解开内层 kind 再判定。一条回执（kind=4，无论明文还是封在
    kind 30 内）MUST NOT 再产生回执——否则两个成员会互相确认对方的确认，房间日志
    无界增长；这与「不为每条入站事件写回执」同源，只是房间路径必须看内层。
  - 回执落不了地时与普通事件一样进 outbox 重试，重连后自动补发。

### 5.5 禁止项

  - MUST NOT 用 client_time 做排序依据
  - MUST NOT 由服务端生成事件 ID
  - MUST NOT 修改已写入的事件（包括"撤回" —— 撤回是新事件，不是删除旧事件）

---

## 6. 条约

### 6.1 结构

  treaty = {
    0: uint,           ; version
    1: hash32,         ; room_id（创世条约的 hash，永不改变；计算时本字段置零）
    2: pubkey,         ; owner（唯一）
    3: uint,           ; epoch
    4: [* member],
    5: [* ap_decl],
    6: join_policy,
    7: [* org],
    8: misc,
    9: signature,      ; owner 签名
  }

  member = {
    0: pubkey,         ; identity
    1: uint,           ; role
    2: timestamp,      ; joined_at
    3: pubkey,         ; invited_by（创世时等于 owner）
  }

  role: 0 = owner, 1 = admin, 2 = member, 3 = observer

  ap_decl = {
    0: pubkey,         ; ap_id
    1: hash32,         ; 该接入点最近一次 ap_announcement 的事件 ID
  }

  join_policy = {
    0: uint,           ; mode：0=open, 1=approval, 2=closed
    1: [* pubkey],     ; approvers
    2: uint,           ; link_ttl（秒）
    3: uint,           ; max_pending
    4: uint,           ; apply_ttl（秒）
    5: uint,           ; on_close：0=pause, 1=revoke
  }

  org = {
    0: pubkey,         ; 组织公钥（用于 org_attestation 验证）
    1: tstr,           ; 组织名称
  }

  misc = {
    0: uint,           ; media_threshold_bytes（默认 64 MiB）
    1: [* pubkey],     ; report_recipients
    2: tstr,           ; name：房间名，≤64 字节；空或缺失表示未命名
  }

  房间名（misc.2）是条约字段，不是客户端的本地标签：同一条约的成员看到同一个名字。
  改名由 owner 发起，写 misc.2 → version + 1 → 重新签名并发布完整条约；epoch 不变
  （§6.3 快政策：misc 变更 owner 单签即生效，无 MLS 变更）。传播走与成员变更相同的两条
  路径：ROOM_PUSH 的 treaty 字段让接入点立刻采纳，一条 kind=3 事件供其余成员从房间日志
  采纳（§6.4）。非 owner 发起的修订 MUST 被拒绝，接入点的拒绝码取决于修订是否带 owner 签名：
  成员自签、保留 owner 字段的修订缺少 owner 签名，先失败于本节验签，接入点回 0x01 BAD_ENCODING；
  成员转发一份 owner 已签修订时条约本身验签通过，但 policy 事件的 writer 不是修订后条约的 owner，
  回 0x09 OWNER_REQUIRED（§6.4）。空名表示未命名，此时
  key 2 省略，未命名的条约与加入该字段之前的字节完全一致。客户端的本机备注不属于协议，
  MUST NOT 写进条约。

  兼容性：未实现该键的客户端在解码后重编码时丢弃未知键（§4.2 的「保留未知键」只约束 CBOR
  层，条约结构体按已知字段重建），因此带名的修订在旧客户端上验签失败——升级前的客户端与
  未改名房间照常互通，改名后需要双方都支持 misc.2。新增键号只加不改，不影响已发布键的含义。

  条约全量传输，不做增量 diff。修订时 version + 1，发新的完整条约。

  ap_set 的有效性前置条件：k 个接入点 MUST 两两处于 peer 状态（§10.5、§12.4）。
  owner 提交涉及 ap_decl 的修订前 MUST 逐对校验（校验方式见 §10.7）；任何一对不通即拒绝提交。

### 6.2 谁可以写条约

  只有 owner 可以写 kind=3（policy）事件。
  其他成员写的 kind=3 MUST 被忽略，并记录为违规（不做惩罚，只做标记）。

  例外：kind=17（rotation，接入点换届）可以由任何成员发起。

  权限矩阵（与 design-notes §6.12 一致）：

    owner     写条约（kind=3）、交接（kind=15）、归档（kind=14）；移除
              admin/member/observer。owner 唯一，本身不可被移除（0x0A）。
    admin     签发邀请（kind=6）、批准/拒绝加入（kind=8/9）；移除
              member/observer。不可移除 admin/owner，不可写条约。
    member    发 content（kind=0/30）、receipt（kind=4）、retention_hint（kind=5）；
              不可移除任何人。
    observer  读取与 receipt；content 是否允许由其实现策略决定。

  admin 之间不可互踢；要动同级只能由 owner 出面。

### 6.3 三类修订

  快政策（join_policy、misc，含房间名 misc.2）：
    owner 单签即生效，不需要 finalize，不需要 joint。理由：紧急止血要秒级。
    不涉及 MLS 状态，因此只 version + 1、epoch 不变。

  常规条约修订（成员、角色、接入点名单）：
    需要 quorum 个现任接入点 finalize + owner 签名。
    涉及接入点名单变更时，走 joint 过渡（joint 过渡）。

  紧急修订（仅限替换接入点）：
    绕过接入点，由成员直接签名（紧急修订的传播与收集）。

### 6.4 commit 与条约的绑定

  kind=2（commit）的 payload 同时包含：

    0: bstr,    ; MLS Commit
    1: hash32,  ; 修订后条约的 hash（MUST 等于同一 epoch 的 kind=3 事件 ID）
    2: [* pubkey], ; 被移除的设备
    3: [* pubkey], ; 被加入的设备
    4: tstr,    ; reason（可空）

  规则：一条 commit MUST 引用它对应的 policy 事件。
  policy 事件 MUST 在同一 epoch 内且由 owner 签名。
  二者缺一，则 commit MUST 被拒绝。

  这是"已从 MLS 移除但条约还在"中间态的防线。

  kind=3 的 payload：

    policy_payload = {
      0: bstr,    ; treaty：修订后完整条约的 canonical 字节
      1: uint,    ; epoch
    }

  epoch MUST 等于条约内的 epoch，否则 0x0C EPOCH_MISMATCH。
  commit 的 treaty_ref MUST 等于该 policy 事件的 ID（不是条约字节的 hash），
  否则拒绝；policy 事件的 writer MUST 等于修订后条约的 owner，否则 0x09
  OWNER_REQUIRED。修订后条约 MUST 能独立验签并通过 §6.1 的结构校验。
  以上任一条不满足即拒绝，不存在「接近」的接受路径。

  同一修订 MUST 允许两次到达接入点：一次作为 ROOM_PUSH 的 treaty 字段（在事件
  入日志前就锁死被移除成员的推送与拉取），一次作为 kind=3 事件（供剩余成员从
  日志采纳）。第二份 MUST 按幂等接受：version 与 epoch 均不倒退、owner 签名
  有效、且 canonical 字节与已存条约完全一致；同版本同 epoch 但字节不同 MUST
  判为 0x0C EPOCH_MISMATCH（分叉）。

### 6.5 归档

  archive = {
    0: pubkey,    ; by（必须等于 owner）
    1: uint,      ; mode：0 = readonly, 1 = frozen
    2: signature,
  }

  归档后：
    readonly  成员仍可发 kind=0/4/5，基础设施事件 11/12 继续；
              MUST NOT 接受 kind=1/2/3/6/7/8/9/10/13/15/17
    frozen    停止接受任何新事件，只允许同步与导出

  readonly → frozen 的 archive 事件（kind=14）仍 MUST 接受：这是 owner 收紧，
  禁止它会让 frozen 永远不可达。frozen 之后不再接受任何事件。

  归档不可逆（没有 unarchive）。要恢复，只能 fork 出新房间。

### 6.6 加密套件

  房间与会话的 MLS 组 MUST 使用 ciphersuite 1
  （MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519，RFC 9420 §17.1）。
  它是 RFC 9420 唯一 mandatory-to-implement 的套件，且认证算法与身份、
  设备证书使用的 Ed25519 一致。

  epoch 内 MUST NOT 改变 ciphersuite：MLS 没有原地换套件的机制。
  升级只能以现有历史为起点 fork 出新房间，旧房间保持原套件直到归档。
  引入第二个套件属于线格式扩展，需修订本规范。

### 6.7 接入点换届（kind=17）

  换届换的是「房间委托了哪 k 个接入点」，不是建交关系，也不移交任何秘密。
  流程：learner 追赶 → joint 双阈值 → 一条 Commit 原子切换。

  kind=17 的 payload：

    rotation = {
      0: uint,    ; type：0=propose, 1=ready, 2=ready_ack, 3=joint_enter, 4=abort
      1: map,     ; body：该 type 的 canonical CBOR map
    }

    propose   = { 0: hash32 room_id, 1: [* pubkey] old_set, 2: [* pubkey] new_set,
                  3: tstr reason, 4: timestamp deadline }
                ; 任何成员可发，不限于 owner
    ready     = { 0: hash32 proposal_id, 1: pubkey ap_id, 2: uint epoch,
                  3: uint tree_size, 4: hash32 root }
                ; 新接入点在追平后发
    ready_ack = { 0: hash32 proposal_id, 1: pubkey by_ap, 2: pubkey ready_ap,
                  3: hash32 root }
                ; 现任接入点比对 root 后发，每个新接入点至少一个 ack
    joint_enter = { 0: hash32 proposal_id, 1: uint epoch, 2: timestamp at }
                                              ; owner 发

    proposal_id = SHA-256(canonical(propose))，不含签名字段，防止提案被改写。

  kind=17 各 payload 的签名由外层事件签名承载，接收方校验事件作者身份
  （propose/abort 须为房间成员，ready 的 ap_id、ack 的 by 必须等于事件作者）。
  ready/ready_ack/joint_enter 的 field 0 是 proposal_id；节点 MUST 忽略
  proposal_id 与当前轮不符的事件 —— 迟到的旧轮报告不得计入新轮。

  一次只换一个接入点：new_set 与 old_set 大小相等，对称差恰好一对
  （一个离开、一个加入）。多换必须串行多次提案。

  joint 期间 finalize 的计算规则：旧集与新集各自都要达到 quorum(k)，两个条件
  同时满足才算固化。joint 超过 72 小时未切换时，节点 MUST 停止把新的 finalize
  计入 joint 双阈值，但仍 MUST NOT 据此撤销已经满足双阈值的固化结果。
  回滚是本地判定，不产生事件；不同节点的回滚时刻可以不同，但已固化事件的最终性
  不随之改变 —— 固化判定只看 (epoch, event_id) 的 finalize 集合，不看本地
  joint 阶段。由日志事件推进生效点的长期方案见 §16 G7。
  切换本身由一条 Commit 与对应 policy 事件（§6.4）共同完成，不单独发 kind=17。
  生效点由日志推进，不由本地时钟判定（对标 Raft joint consensus，§16 G7）：

    - 观察到新 epoch 的条约 commit（且 policy 绑定正确）→ switch 到 new_set；
    - 收到同一 proposal_id 的 abort（kind=17 type=4）→ 回到 old_set，joint 结束；
    - joint 超过 72 小时未切换只置告警，不自动回滚：本地超时不能决定安全性。

  abort payload（与 rotation 外层同构）：

    abort = { 0: hash32 proposal_id, 1: uint epoch, 2: tstr reason }
            ; 任一成员可发；不同 proposal_id 的 abort MUST 忽略

---

## 7. finalize 与固化

### 7.1 结构

  finalize_payload = {
    0: hash32,     ; event_id：被确认的事件
    1: uint,       ; epoch：确认时的房间 epoch
    2: hash32,     ; seen_root：该接入点当时的日志 Merkle 根
    3: pubkey,     ; ap_id：签章接入点
    4: [* hash32], ; batch：可选。同一接入点一次确认的其余事件（批量盖章，§16 G13）
  }

  batch 缺省为空；实现 MUST 把 field 0 与 batch 合并去重后逐条计数。批量只为
  降低 k 倍放大，不改变固化含义：batch 里的事件各自独立获得该 AP 的一票。

  finalize 事件本身是一条普通事件：kind=11，writer = 该接入点的设备公钥。
  它因此走正常的日志与同步通道，不需要单独的协议。

### 7.2 quorum

  k = 条约里 ap_decl 的数量。
  quorum(k) = floor(k/2) + 1。

  一条事件获得 quorum 个来自不同 ap_id 的 finalize 即固化。

  MUST 按 (epoch, event_id) 归组计数：同一 event_id 在不同 epoch 的 finalize
  MUST NOT 合并。同一 ap_id 的多个 finalize 只计一次；一条批量 finalize 对
  batch 内每个 event_id 各计一票，批内重复 MUST 去重。
  MUST 验证 finalize 的 writer 设备证书属于该 ap_id。

  finalize、checkpoint、archive、ap_peer、ap_unpeer、rotation 等基础设施事件
  不以「自身获得 quorum」作为生效条件，否则会无限递归；它们由签名与结构校验决定。

### 7.3 checkpoint

  checkpoint_payload = {
    0: uint,       ; tree_size
    1: hash32,     ; root（RFC 9162 Merkle 根）
    2: uint,       ; epoch
    3: hash32,     ; scope：房间为 room_id；单聊/全局为全零
  }

  接入点定期（默认每 100 条事件或每 10 分钟）发布 kind=12 事件；日志自上次声明后
  没有变化时 SHOULD 跳过，重复声明不携带新信息。

  收到其他接入点的 checkpoint 时：
    - tree_size 小于本地已记录的该接入点在同一 scope 下的最大 tree_size
      → 拒绝并告警（回退攻击）
    - 同 tree_size 不同 root → 立即告警（split view）

  不同 scope 的 checkpoint MUST NOT 互相比较 tree_size：房间日志与单聊日志
  的事件集合不同，大小关系没有意义。判定只在同一 (writer, scope) 内进行。

  判定顺序 MUST 为：

    1. tree_size < 已记录最大值              → 拒绝，不看 root
    2. tree_size 等于某已记录值且 root 不同    → split view 告警
    3. tree_size 更大 → 先索取并验证与旧根的 consistency proof（§8.2 的
       RFC 9162 结构），通过后才推进最大值

  第 3 步在证明通过前 MUST NOT 记录新的 (tree_size, root)。
  理由：先记录后验证，会让一个撒谎的接入点用一次「大 size、假 root」
  把其他节点的已记录最大值抬到诚实日志之上，此后诚实的 checkpoint
  全部被判为回退 —— 这是无需算力就能造成的持久拒绝服务。

### 7.4 暂定与界面

  未达 quorum 的事件处于暂定态，线性化结果可能重排。
  客户端 SHOULD 用视觉区分暂定与固化的消息，而不是隐藏暂定消息。

  单聊没有 finalize，因此没有暂定态，见 §11。

### 7.5 冲突

  同 epoch 的两个 commit：先获得 quorum 的胜出。
  落败方收到 reject 后，在下一 epoch 重试。

  两 admin 同时移除同一成员：落败方重试时发现目标已不在成员集合，
  MUST 视为幂等成功，不报错。

---

## 8. 同步

### 8.1 索引

  每个节点为 (writer, seq) 维护一个有序索引。
  索引需支持：
    - 区间指纹（用于 RBSR）
    - rank/select（按序数定位）
    - 按区间枚举

### 8.2 RBSR

  同步使用范围集合协调（range-based set reconciliation），线格式为 RECONCILE(24)
  与 RECONCILE_REPLY(25)，指纹算法固定（§16 G11）：

  - 记录排序键： (writer_bytes, seq)，按字节序
  - 记录摘要： SHA-256(writer || seq 的 8 字节大端)
  - 区间指纹：区间内摘要按 32 字节小端整数相加 mod 2^256，附条目数的 base-128
    varint（高位在前、除末字节外置续位），对拼接结果取 SHA-256 前 16 字节。
    空区间的指纹是固定值（零和 + 单字节 0x00）。MUST NOT 使用事件 ID，
    MUST NOT 让实现自选哈希或编码 —— 双方算法不一致时同步会退化为全量交换
  - 区间描述为 {0: upper (writer, seq), 1: mode, 2: payload}，按 upper 升序排列，
    每段下界是上一段的 upper；mode 0=skip（指纹一致，跳过，payload 空）、
    1=fingerprint（16 字节指纹，对方继续下钻）、2=idlist（区间条目少于阈值时
    直接发 [{0: writer, 1: seq, 2: event_id}]）
  - 递归下钻，只传输不匹配区间
  - 阈值 t：区间内条目少于 t 时直接发送条目，不再切分（默认 t = 64）

  指纹是 multiset 摘要，恶意对端仍可在 256 位域上构造碰撞，因此差集应用前 MUST
  逐条校验事件签名与 (writer, seq) 内容；对不可信对端 SHOULD 随机化区间边界。

  通信量应为 O(对称差)，轮次 O(log n)。

  接入点之间由后台任务主动对账：先做 RBSR 多轮下钻定位缺失的 (writer, seq)，再按
  每个 writer 最早的缺失 seq 作游标用 ROOM_SYNC 补副本；共享前缀不重发。
  AP↔AP 的 RECONCILE 用可选字段 1 (room_id) 指明协调的房间，下钻轮次为 O(log n)。

### 8.3 加入

  新成员加入 MUST NOT 接收历史。
  实现约束：发给新成员的 ROOM_PULL 游标下界 MUST 从加入 epoch 的起始位置开始，
  MUST NOT 从 seq 0 返回加入前的房间日志。
  加入时只交换：
    - 最新条约
    - MLS GroupInfo
    - ratchet_tree
    - 当前 epoch 之后的事件

  代价：新成员看不到加入前的内容。这是已定取舍，不是缺陷。

  条约版本链（§16 G9）：接入点在 JOIN_REPLY（§10.4）字段 2 附 policy_chain，
  从 genesis 到最新版逐版排列，每版是 owner 签名的规范条约字节。新成员 MUST 验证：
  room_id 全部一致、version 从 0 连续递增、epoch 单调不减、最新版与随后 kind 21
  welcome 携带的条约逐字节相同；任一项不符 MUST 拒绝登记房间。链缺失（旧接入点，
  或该接入点未持有完整历史）MUST 按兼容处理，但客户端 MUST 在界面与诊断中标记
  「版本链未验证」。链只证明版本历史未被替换，不证明 owner 交接：v1 条约没有
  prev_owner 字段，换 owner 只能作为既有 owner 签名的某一版出现。

  实现映射（房间事件加密）：
    - 房间事件一律以 kind 30 sealed 投递，payload 是 MLS PrivateMessage，明文为
      内层信封 {kind, body}；外层 kind 不泄露消息类型。无 MLS 组的房间按明文投递
      （兼容旧数据与测试）。
    - 成员变更：owner 用新成员名片里的 key_package 生成 commit，作为 kind 31 广播给
      现有成员（拉取后合并、跟随 epoch），并用 kind 21 room_welcome 直投新成员，
      携带最新条约、入口 AP 与 welcome。
    - KeyPackage 随 contact_card 字段 8 分发；没有 KeyPackage 的联系人留在条约里、
      暂不进 MLS 组，待后续 add。

### 8.4 不做

  - MUST NOT 全量拉取历史作为常规同步手段
  - MUST NOT 用快照替代同步（没有历史快照机制）
  - MUST NOT 让接入点成为唯一同步源

---

## 9. 媒体

### 9.1 manifest

  manifest = {
    0: hash32,        ; object_hash = BLAKE3(plaintext)
    1: uint,          ; size（明文字节数）
    2: tstr,          ; mime
    3: hash32,        ; key_id = BLAKE3("aoao media key id" || object_key)
    4: [* source],    ; 取数提示，按优先级
    5: uint,          ; nonce 长度（用于解密，当前固定 12）
  }

  source = {
    0: uint,          ; type：0=peer, 1=delegate, 2=oss
    1: bstr,          ; addr：peer/delegate 为端点提示（EndpointHint 的 canonical
                      ;      CBOR，字段见 §2.1：id/addrs/http/issued_at/…/sig），
                      ;      oss 为 URL
    2: uint,          ; expires（0 = 不过期；oss 必须非 0）
  }

  manifest 在 kind=0 payload 的 key 1 中传输（在 MLS 密文内）。payload 形态：

    content = {
      0: tstr,        ; 文本（可为空）
      1: bstr,        ; manifest 的 canonical CBOR（可选）
      2: bstr,        ; key_blob（仅当有 key 1）：epoch(8) || nonce(12) || 封装的对象密钥
      3: tstr,        ; forward_from（可选）：转发件里原发送者的显示名（见 5.2）
      4: event_ref,   ; quote（可选）：本条消息回复的事件（见 5.2）
    }

  没有 key 1 就是纯文本消息；媒体落地之前的旧事件 payload 是原始 UTF-8 文本，
  解码时按文本处理。key 3/4 都是**可选增量（additive）**：不带它们的 payload 与
  旧格式逐字节相同，故这是兼容扩展而非线格式破坏；改变已发布 key 的含义或重新
  编号才是线格式变更，需要规范修订。key 4 而非 key 2 承载引用，是因为 key 2 已
  被 key_blob 占用（同一 map，冲突即歧义）。
  引用无法解码时 MUST 只丢弃引用、保留正文，不得让整条消息不可读。

  对象密文本身按 `nonce || ciphertext` 组成（nonce 随对象走，存储方只见不透明
  字节），按 §2.4 分片后用 BLOB_PUT 放到接入点，key 为 object_hash。

### 9.2 加密

  每对象一把随机 32 字节密钥，ChaCha20-Poly1305，随机 12 字节 nonce。
  密钥用房间的 MLS exporter 封装后随 manifest 传输（payload key 2）。封装使用
  exporter label 固定为 "aoao media key"：

    key_blob = epoch(8, BE) || wrap_nonce(12) || AEAD(exporter_secret(epoch), object_key)

  接收方按 key_blob 里的 epoch 取该 epoch 的 exporter secret 解封，MUST 保留该
  epoch 的 exporter secret 至少到该消息不再可读，否则历史附件无法解封；实现可以
  在每次持有该 epoch 时缓存它（不必等待接收方晚到时再回查）。
  存储方（含 OSS）只能看到密文与大小——这一条只适用于有 MLS 组的房间；单聊与
  无 MLS 的明文房间见下。

  单聊没有 MLS 组：封装密钥由两名成员用各自身份确定性派生
  （BLAKE3("aoao media key" || min(a,b) || max(a,b))），epoch 前缀为 0。
  没有 MLS 组的房间（媒体落地前的明文房间）用 BLAKE3("aoao media key" || room_id)，
  epoch 前缀同样为 0。这两类派生的输入（成员身份公钥、room_id）都是接入点可见的
  公开值，接入点因此能推导封装密钥、解封对象密钥并解密密文；封装只挡住不知道这些
  输入的第三方对象存储（OSS）。单聊消息本身是明文，这层封装不构成单聊的 E2EE。

  MUST NOT 用同一密钥加密两个对象。
  MUST NOT 把密钥写入 URL 或对象 key。

### 9.3 取数

  按 sources 顺序尝试：peer → delegate → oss。
  成功后 MUST 做 BLAKE3 校验；失败即丢弃、降级到下一个源。

  取数按 §2.4 的分片协议进行：从 offset 0 起逐片 BLOB_GET，直到 reply 的 last
  为真；片必须落在请求的偏移上、total 全程不变且各片长度之和等于 total，否则按
  传输失败处理而不是当作对象。拼装完成后做一次 BLAKE3(明文) = object_hash 校验，
  之后按上一条缓存。

  对象大小上限是 media_threshold_bytes（默认 64 MiB，§6.1），计的是存储的密文；
  明文字节因此最多为该值减去封装开销（nonce 12 + tag 16）。大于上限的对象 MUST
  被发送方拒绝，不得只让接入点在传输中途以 0x11 拒绝。

  上传中途断开时不会有半截对象（§2.4）：重传 MUST 从 offset 0 重新发整对象，
  不得假定接入点保留了上一次的部分字节。

  取到并校验成功后 SHOULD 缓存明文；该对象之后 MUST 从本地缓存直接读，不再走网络。

  大于 media_threshold_bytes（默认 64 MiB）的对象 MUST NOT 有 oss 源。

### 9.4 对象 key

  OSS 对象 key MUST 等于 object_hash 的 hex 或 base32，不得包含房间 ID、
  文件名、上传者信息。

### 9.5 举报

  report = {
    0: hash32,        ; room_id
    1: pubkey,        ; reporter
    2: [* event_ref], ; targets：被举报事件，至少一条
    3: uint,          ; category：0=spam, 1=abuse, 2=illegal, 3=other
    4: tstr,          ; 可选 detail：举报人自述，≤1024 字节
    5: timestamp,     ; at
    6: signature,     ; reporter 签名
  }

  载荷 MUST NOT 包含被举报内容的明文或密文。群聊端到端加密，接收方既无法
  解密密文，也无法验证转载的明文确实出自被举报者；举报只报引用、类别与自述。
  detail 是举报人自愿提供的内容，不是平台抓取。

  接收方由条约 misc.report_recipients（§6.1）指定，MUST 是房间成员；
  为空时客户端 MUST 提示「该房间不接受举报」，而不是静默丢弃。

---

## 10. 邀请

### 10.1 链接

  aoi1 + base64url(canonical(CBOR map))，目标 ≤ 280 字符。
  实测：3 个 32 字节入口接入点 + room_id + token + inviter_hint = 264 字符。

  ap_endpoint 是 32 字节 endpoint id，不是完整 endpoint hint。280 是「便于打印
  与扫码」的目标，不是硬上限：带 http_hint 的链接会更长，客户端 MUST 按实际长度
  选择 QR 版本，MUST NOT 截断链接。
  链接 MUST 至少提供一个可用的入口地址：http_hint 非空，或 ap_endpoint 的地址
  已通过关系渠道另行分发。只有 id 且无 http_hint 的链接，接收方 MUST 在解析后
  明确报告「入口地址缺失」，不得静默尝试。

  invite = {
    0: uint,        ; version
    1: uint,        ; kind：1=一次性, 2=房间链接, 3=联系人
    2: hash32,      ; room_id（kind=3 时为全零）
    3: [* bstr],    ; ap_endpoint（最多 3 个入口接入点）
    4: bstr,        ; token（32 字节）
    5: uint,        ; expires_at
    6: bstr,        ; recipient_pub（可选，32 字节）
    7: bstr,        ; inviter_hint（8 字节，公钥前 8 字节）
    8: bstr,        ; org_attestation（可选）
    9: tstr,        ; http_hint（可选，明文 HTTP 入口 URL）
  }

  未知 key MUST 被忽略。链接解析失败 MUST 给出明确错误，不静默失败。

  kind=3 是联系人链接：room_id 全零，不指向房间。接收方 MUST 把它与房间类
  链接区分，MUST NOT 送进房间加入流程。其解析流程尚未定义，见 §16 G14。

  链接里的 ap_endpoint 是「房间入口」，不是被邀请者的 home AP。
  加入后成员 MUST 自己选 home AP 才能被联系（§10.6）。

  部署约定：接入点的 HTTP 入口 SHOULD 提供
  `GET /.well-known/aoao/ap-hint`，返回 200、`application/json`，body 为
  `{"hint":"<当前签名端点提示的小写 hex>","ap_id":"<hint.id 的小写 hex>"}`。
  提示 MUST 在请求时现签（issued_at 为接入点当前时钟，有效期 30 天），MUST NOT
  回放启动时的旧提示——长期运行的接入点会因此发出已过期的提示。客户端据此把
  「用户填写的域名」绑定为该接入点，并核对该提示里 http 入口的域名与用户填写的
  一致；核对失败 MUST 报告域名不是该接入点入口，不得绑定。

  该路径不是 §2.4 帧，不参与握手、不改变协议状态；POST 帧路径完全不受影响，
  除该路径外的非 POST 请求仍返回 405。发现失败不构成协议错误：客户端 MUST 给出
  可读错误（超时、无法连接、未开启发现、内容无法识别），不得把状态码或原始
  字节当作协议结果。

### 10.2 token 生命周期

  issued → pending（出示后 10 分钟） → used（external join 完成）
                                      → released（pending 超时）
                                      → revoked（invite_revoke）

  token 占用的权威是 owner（或 approver）签名的 join_approve（kind=8）与随后的
  commit/policy；join_request 只是 AP 本地的申请记录，不是事件、不进房间日志
  （申请人尚非成员）。接入点的 pending 表是缓存，MUST 持久化，但 MUST NOT 被
  当作跨 AP 的权威。同一 token 在多个入口接入点并发出示时，各 AP 各自登记
  pending；owner MUST 只批准一个 request_id（request_id 由 room_id、申请人与
  token_hash 确定性计算，同一申请人在不同 AP 出示得到同一 id）。因此 token
  泄露最多污染 pending 队列，不能造成两人同时入群。
  token_hash = SHA-256(token)。

### 10.3 grant

  invite_grant_payload = {
    0: hash32,     ; token_hash
    1: uint,       ; kind
    2: uint,       ; role_hint
    3: uint,       ; expires_at
    4: uint,       ; max_uses
    5: pubkey,     ; issuer
  }

  MUST 由房间内的 admin 或 owner 签发。
  接入点收到后记入自己的 token 表。

### 10.4 审批

  approval 模式下，出示 token 只产生 AP 本地的 join_request 记录（不是事件）：

  join_request_payload = {
    0: hash32,     ; request_id = SHA-256(room_id || requester_pub || token_hash)
    1: hash32,     ; token_hash
    2: pubkey,     ; requester_pub
    3: bstr,       ; profile（自签名 profile 事件）
    4: timestamp,  ; requested_at
  }

  approver 签 join_approve（只含 request_id + sig）后，接入点放行。
  默认 1-of-N；N-of-M 为可选项。

  线上出示（帧 26/27）：

    join        = { 0: hash32 room_id, 1: hash32 token_hash, 2: pubkey requester,
                    3: bstr profile（自签名 profile 字节） }
    join_reply  = { 0: uint state（0=pending, 1=approved, 2=rejected）,
                    1: hash32 request_id,
                    2: [* bstr] policy_chain? }   ; genesis→最新，仅 approved（§8.3）

  policy_chain 逐版是 owner 签名的规范条约字节，按 version 升序；只在 state=approved
  时填充，pending/rejected 省略。接入点无法给出完整链（缺 genesis 或版本断号）时
  省略字段，申请人按兼容处理并标记「版本链未验证」（§8.3）。

  request_id = SHA-256(room_id || requester || token_hash)，确定性；同一申请人在
  不同入口接入点出示同一 token 得到同一 request_id，重复出示按幂等返回。
  接入点把 pending 持久化，但 pending 不是权威：只有 owner/approver 的
  join_approve 事件与随后的 commit 才使申请人入群（§10.2）。

  MUST NOT 在 join_request 中加入申请理由等自由文本字段。

  owner 查询待审申请（帧 30/31）。pending 队列分布在多个入口接入点，owner 的
  客户端 MUST 逐 AP 查询并按 request_id 合并；单点不可达是跳过，不是错误：

    pending_joins        = { 0: hash32 room_id, 1: uint limit? }
    pending_joins_reply  = { 0: hash32 room_id, 1: [* pending_join_row] }
    pending_join_row     = { 0: hash32 request_id, 1: pubkey requester,
                             2: hash32 token_hash, 3: bstr profile,
                             4: timestamp created_at, 5: uint state }

  鉴权：只有 room.treaty().owner 可以查询，其他任何身份（含 admin、approver）
  MUST 收到 OwnerRequired（0x09）；房间不存在或该 AP 未持有房间返回 NotAttached
  （0x17）。查询是只读、幂等的：它返回 AP 本地缓存，不产生事件、不改变 state。
  limit 是上限提示，AP MAY 返回更少；单次应答建议不超过 500 行。
  state 取值与 join_reply 一致（0=pending, 1=approved, 2=rejected）。

  审批仍以房间日志为准：owner 客户端把 join_approve（kind=8）或 join_reject
  （kind=9）作为房间事件写入日志（未密封，AP 才能读到），AP 在下一次 ingest 时
  结算缓存；因此查询结果可能滞后于日志，owner 不应把 pending 应答当作决定。

### 10.5 接入点建交

  接入点零准入：任何人可生成 node key 并运行接入点，不需要任何人批准。
  「建交」是接入点之间的双边关系，不是入网许可，不产生「邦联成员」身份。

  ap_invite = {
    0: uint,        ; version
    1: pubkey,      ; inviter_ap
    2: pubkey,      ; invitee_ap（全零表示可转赠的开放邀请码）
    3: timestamp,   ; expires_at
    4: uint,        ; max_uses（0 表示不限；开放邀请按 nonce 计数）
    5: bstr,        ; nonce（32 字节，唯一）
    6: signature,   ; inviter 签名
  }

  ap_peer = {
    0: uint,        ; version
    1: pubkey,      ; ap_id（自签，等于发送方 hello 的 identity）
    2: bstr,        ; endpoint_hint（发送方的地址提示）
    3: timestamp,   ; issued_at
    4: signature,   ; 由 ap_id 签
  }

  ap_unpeer = {
    0: uint,        ; version
    1: pubkey,      ; ap_id
    2: timestamp,   ; issued_at
    3: signature,   ; 由 ap_id 签
  }

  ap_invite_link = api1 + base64url(canonical(ap_invite))

  建交流程：

    1. 接入点 A 生成 ap_invite，交给候选接入点 B（任意渠道）。
    2. B 解析链接、连 A、出示 ap_invite。
    3. A 验证签名、有效期、uses 与 invitee_ap 匹配。
    4. 双方交换 ap_announcement。
    5. 双方各发一条 ap_peer 帧，携带自己的 endpoint_hint 与建立时间；
       需要留痕的部署可另写一条 kind=18 事件到本地日志（可选）。
    6. 之后双方可以互相代投，并可以互查可达性（见 10.6）。

  ap_peer 的 endpoint_hint 是代投与可达性查询的唯一地址来源：收到后按
  id → hint 记录。直投先试 hint.addrs 的 QUIC；失败或缺失时试 hint.http；
  两者都不可达则该边当前不可用。hint 过期即失效，须重新建交或刷新，
  MUST NOT 继续用过期地址重试。

  ap_peer 只在双方之间有效，MUST NOT 被转发给第三方，也 MUST NOT 被解释为
  「对方属于某个邦联」。建交图是若干连通分量（子网），没有全局目录。

  代投规则（必须与建交同时遵守）：

    - 接入点收到代投请求时，MUST 校验收件人是否登记在本接入点。不是则拒收。
    - 接入点 MUST NOT 把消息再转发给第三个接入点。
    - 因此消息在接入点之间最多走一跳；跨子网不可达是合法终态。

  断交：ap_unpeer（kind=19）由任一方向签发，立即生效。断交后经这条边的代投
  全部不可达。断交是可见的，与黑名单不同，它是对等方之间的外交关系终止。

  批量预签发：一个接入点可签出若干 invitee_ap 为全零的邀请码长期保管，
  避免「老接入点下线后新接入点找不到人建交」。

  同房间委托的接入点之间另有房间日志追平通道（帧 28/29）：

    room_sync        = { 0: hash32 room_id, 1: [* (pubkey writer, uint next_seq)] cursors }
    room_sync_reply  = { 0: hash32 room_id, 1: [* bstr] events }

  授权不是「建交」而是「同房间委托」：请求方 ap_id MUST 在该房间的
  treaty.ap_decl 中（rotation learner 的 new_set 在过渡期临时计入）。它不扩大
  §10.5 的建交语义，也不授予跨房间内容可见性。事件仍为密文，接入点不解密。

### 10.6 归属与可达性查询

  归属凭证（attachment）不进日志、不同步，只在成员与接入点之间有效：

  attachment = {
    0: uint,        ; version
    1: pubkey,      ; member（身份公钥）
    2: pubkey,      ; ap_id
    3: timestamp,   ; issued_at
    4: timestamp,   ; expires_at
    5: bstr,        ; contact_digest（可选：该成员当前 contact_card 的 hash）
    6: signature,   ; member 签名
  }

  接入点保存归属表：member → {issued_at, expires_at, contact_digest}。
  该表 MUST NOT 发布、MUST NOT 用于公开查询、MUST NOT 进入任何事件。

  成员 MUST 至少登记一个接入点；SHOULD 登记两个不同运营方的接入点。
  多归属只为解决「成员地址的可用性」：发送方按 contact_card 向全部 home AP
  各投一份。接入点之间不需要互相同步，也不需要互为备份。

  可达性查询（请求-响应，不是事件）：

    query = { 0: pubkey }   ; 被查询的身份
    reply = { 0: bool }     ; 是否登记在本接入点

  只回 yes/no，MUST NOT 回成员名单。回答真伪由接入点自行承担，协议无法验证。

  迁移指针：成员换 home AP 后，旧接入点在收到投向该成员的投递时，
  若本地保存了该成员签名的迁移指针，MUST 返回指针而不是静默丢弃：

  redirect = {
    0: uint,        ; version
    1: pubkey,      ; member
    2: [* bstr],    ; new_ap_endpoint
    3: timestamp,   ; issued_at
    4: timestamp,   ; expires_at（建议 30 天）
    5: signature,   ; member 签名
  }

  迁移指针是凭证，不是事件。没有它时，旧接入点直接拒收，发送方得到终态不可达。

  凭证的线上提交（帧 22 CREDENTIAL / 帧 23 CREDENTIAL_REPLY）：

    credential       = { 0: uint（0=attachment, 1=redirect）, 1: bstr（凭证 canonical 字节） }
    credential_reply = { 0: timestamp（该接入点认可到的到期时间） }

  接入点 MUST 校验凭证里的 member 与本次连接的认证身份一致，不一致回 0x02；
  attachment 的 ap_id 必须等于本接入点，否则回 0x08。凭证不进日志、不回读。

  滚动替换（先加后减）：

    1. 新 AP 就绪：提交 attachment，收到 credential_reply 后才把它加入
       home_ap_endpoints —— 失败的步骤不留半登记地址。
    2. 切换名片：home_ap_endpoints = 旧 + 新，向所有联系人重新分发 contact_card；
       旧 AP 继续接收，全程不存在零可达窗口。
    3. 收尾：向旧 AP 提交 redirect（new_ap_endpoint 为剩余 home AP），再把它从
       home_ap_endpoints 移除并再次分发名片。旧 AP 不可达时跳过提交，指针只是
       尽力而为；此时发往旧地址的投递得到终态不可达。

  不做全局目录：接入点列表只在建交双方之间交换；新接入点靠种子清单、
  手动输入或邀请链接发现网络。

### 10.7 接入点互通校验

  owner 在创建房间或修改 ap_set 前 MUST 逐对校验新集合两两建交（§6.1）。
  校验是一问一答，不是事件，也不进任何日志：

    peer_query = { 0: pubkey }   ; 目标 ap_id
    peer_reply = { 0: bool }     ; 是否已建交

  规则：

    - 任何持有有效设备证书的连接都可以查询；回答 MUST 只含 bool。
      不要求查询方本身已建交：建交图泄露的是接入点拓扑，而归属表（§10.6）
      才是社交图、必须私有。若要求查询方是 peer，owner 在创建房间前就无权校验。
    - SHOULD 限速（建议每连接每秒 ≤ 8 次），超出回 0x11 QUOTA_EXCEEDED。
    - owner 逐对查询 k(k-1)/2 对，全部 true 才提交；任一 false 或不可达即失败，
      并指出是哪一对。失败 MUST 发生在提交前，避免建出收不齐 quorum 的房间。
    - 接入点在被写入 ap_set 时 SHOULD 自校验并拒绝未建交的集合，作为双保险；
      但 owner 的预检是主路径，因为它是唯一能在创建前给出可读错误的位置。

  这是 §6.1「两两处于 peer 状态」唯一的可判定校验方式：建交图不公开，
  只有当事接入点知道自己的边，所以询问对象只能是接入点本身。

---

## 11. 单聊

### 11.1 会话对象

  session = {
    0: hash32,     ; session_id = SHA-256(sorted(pub_a, pub_b))
    1: pubkey,     ; a
    2: pubkey,     ; b
    3: uint,       ; created_at
    4: [* bstr],   ; ap_set：固定 3 个接入点端点
  }

  会话没有 owner、没有条约、没有 finalize。单聊依赖接入点投递与暂存。

  ap_set 的构成：a 的锚点接入点、b 的锚点接入点、一个双方都接受的中立第三方。
  锚点未设定时用该成员 home_ap_endpoints 的第一项。
  其中 MUST 至少两个两两可达（直投或建交，见 10.5、10.6），否则 ap_set 无效。
  任一接入点不可用不影响收发，即 2-of-3 可用。

  协商流程（对标 ICE 的 gather → exchange → check → nominate，RFC 8445）：

    1. gather：发起方取自己的锚点、对方 contact_card 的第一项，以及一个中立
       第三方候选；不足三个时用双方名片里其余地址补齐。集合固定为恰好 3 个，
       顺序即优先级。
    2. exchange：发起方（controlling）把集合、session_id 与 32 字节 nonce 放入
       kind 22 session_offer 直投；接收方（controlled）不回 offer，只回 kind 23。
    3. check：接收方先校验集合包含自己的锚点，然后对集合中每一对端点发
       PEER_QUERY（§10.7），确认是否两两建交。必须遍历全部对再判定，
       MUST NOT 以第一个成功即断定可达（regular nomination，RFC 8445 §8.1.1）。
       任一对成立即集合有效；全部不成立则 reason=1。
    4. nominate：接收方接受时把同一集合写入会话，answer 原样带回集合；
       发起方只在 answer 回显自己存下的 nonce 时才采纳，防止陈旧或伪造答复。
       拒绝时 answer 只回 reason，双方均不写会话。

  冲突：同一会话已有协商结果（epoch>0）时，重复的相同集合按幂等回复 ok，
  不同集合回复 reason=3；仅有一张名片带来的投递地址（epoch=0）不算协商结果。

  建立会话时双方交换 contact_card：

  contact_card = {
    0: pubkey,     ; member
    1: [* bstr],   ; home_ap_endpoints（含锚点）
    2: bstr,       ; push_endpoint（可选）
    3: uint,       ; version
    4: timestamp,  ; updated_at
    8: bstr,       ; key_package（可选，MLS KeyPackage；随名片分发，§8.3）
    9: bstr,       ; profile（可选，自签 Profile 的完整字节；§3.5）
    5: signature,
  }

  字段 9 让一段关系的建立只交换一次：收到名片即得到投递地址与显示资料。
  profile 必须由名片 member 自签且 member 与字段 0 一致，接收方 MUST 分别验证
  名片签名与 profile 签名；验证失败的 profile 视为缺失，名片本身仍可用于投递。

  签名域变更（v1 → 本版）：字段 9 参与 unsigned_bytes 的 canonical CBOR，因此
  带 profile 的名片是一个新的签名域。旧实现按字段 0–8 计算签名域，收到带字段 9
  的名片会验签失败，这是有意的线格式变更（见 vectors-00.txt 的 contact_card）。
  未携带字段 9 的名片字节与本版之前完全一致，仍 MUST 被接受。

  contact_card 按关系分发，MUST NOT 发布到公开位置。

### 11.2 事件

  复用 §5 的事件结构，kind 只允许 0/1/2/4/5、名片 20（§11.6）与会话协商的 22/23。
  commit 冲突用 commit_hash 字典序取小者，落败方重试下一 epoch。
  没有 quorum 概念，因此也没有暂定态。

### 11.3 投递与暂存

  发送方按 contact_card 的 home_ap_endpoints 向全部 home AP 并发直投（一跳）。
  每个 AP 各存一份；去重靠 (writer, seq)。

  选路顺序：目标的 QUIC 地址（endpoint_hint.addrs）→ 目标的 HTTP 入口
  （endpoint_hint.http）→ 由自己的 home AP 代投 → 0x15 终态。
  每一步记录实际路径，可判定、可观测，不靠超时推断。

  任一 AP ACK 即视为投递成功，未 ACK 的进入后台补投队列，不阻塞 UI。
  全部直投失败后，尝试由自己的 home AP 代投（两跳，需双方 AP 已建交）。
  两者都不成立时返回终态不可达，不重试、不降级。

  接收方上线后并发连全部 home AP，各取 checkpoint；tree_size 最大的源作为首轮
  主源以减少轮次，它是启发式而不是完整性判据（见下）。其余源用 RBSR 合并差集。
  任一 AP 成功只表示该源的差集已合并，不表示已拿到全部事件。

  checkpoint 查询用独立帧，不拉事件：

    ROOM_HEAD（帧 20）        = { 0: room_id }
    ROOM_HEAD_REPLY（帧 21）  = { 0: tree_size, 1: root, 2: epoch }

  接收方先对每个源发 ROOM_HEAD，按 tree_size 降序排列：最大者为主源，先拉全量；
  主源的 cursors 随之推进，其余源只返回差集（通常为空）。无法应答的源（不可达、
  非成员、AP 无此房间）排到末尾，仍保留为回退。
  排序只看 tree_size；root 与 epoch 只用于诊断与 split view 告警（§7.3），
  不参与排序，避免把一次「大 size、假 root」当成同步源选择依据。
  该排序只是减少轮次的启发式：不同 AP 的房间日志集合不同，tree_size 不可比；
  必须对全部可达源求 RBSR 并集，任一源成功只表示该源差集已合并。

  暂存由接收方的 home AP 承担：消息在其上短期保留。接收方处理完一批事件后
  发送 PULL_ACK 确认进度：

    pull_ack = {
      0: recipient,   ; 必须是连接认证的 identity
      1: cursors,     ; [(writer, next_seq)]，语义同 PULL
    }
    pull_ack_reply = { 0: acked }   ; 本次新标记为已送达的投递条数

  PULL 的 recipient MUST 等于连接认证的 identity，否则返回 0x17（NOT_ATTACHED）；
  否则任何持证连接都能读取其他成员的收件箱。

  PULL_ACK 为帧 15，应答 PULL_ACK_REPLY 为帧 16。AP 把 (writer, seq < next_seq)
  且尚未确认的投递标记为已送达；recipient 与连接身份不一致时返回 0x17，
  防止其他设备代为删除消息。未确认的投递按 TTL 过期删除，已确认的同样保留
  TTL 后才删除，因此客户端崩溃不会立即丢消息。
  发送方自留作为最后兜底。协议不要求成员暂存他人消息，
  也不要求接入点之间互为备份 —— 副本冗余由发送方全投实现。

### 11.4 可达性

  三种结局：直投可达、代投可达、不可达。全部可判定，不依赖超时推断。

  成员换 home AP 时 SHOULD 保留一个长期不变的锚点接入点，并在旧接入点
  留下迁移指针（见 10.6），否则未通知的联系人将持续投递到已失效地址。

### 11.5 升级

  单聊升级为房间是分支：以会话历史为起点建新房间，原会话不变。
  MUST NOT 原地把 session 改造成 room。

### 11.6 添加联系人与通知

  添加联系人是本机动作：单向、静默，不产生事件，对方无感知。

  名片的获取只有三条途径：房间内成员互投 kind 20；旁路交换（二维码、文本、
  名片字节）；aoi1 kind=3 联系人链接（解析见 §16 G14）。
  添加（add_contact）只做三件事：验名片签名、写本地联系人表、写一条 epoch=0
  的投递地址行。MUST NOT 产生事件、MUST NOT 同步、MUST NOT 写任何日志。

  规范 MUST NOT 定义好友请求、待通过、拒绝等关系状态，MUST NOT 定义任何
  「被添加」通知；对方 MUST NOT 有接口查询谁添加了自己。理由：没有权威方
  记录社交图，名片是按关系分发的一次性凭证，拿到名片即隐含一次既有关系；
  引入请求态会把社交图变成可枚举对象，与「无全局目录」（§5.0）冲突。

  本地联系人行分两类，只影响通知，不影响投递与显示资料：

    active    本机主动添加对方，或本机对对方发出过内容事件（即回复过）；
    passive   本机被动收到对方名片、验签通过后自动入表。

  投递资格：单聊投递的权限来自「发送方持有接收方名片」，不来自接收方的批准。
  接入点的投递校验只有四项——发送方设备证书有效、接收方归属本接入点（否则
  0x17）、来源配额未超限（否则 0x11）、来源不在黑名单（否则 0x18）。MUST NOT
  要求接收方先批准、先建会话或先互加：单聊没有前置成本，防御只有来源配额与
  黑名单（design-notes §3.4）。因此 A 单边添加 B 后即可投递。

  接收侧 MUST 静默入箱：

    - 收到未知身份的会话协商（kind 22）时 MUST 保存该 offer，MUST NOT 因
      「对方未被自己添加」而丢弃或回绝；MUST NOT 为陌生来源主动发起可达性
      查询（PEER_QUERY 有成本，留到本机回复时再走 §11.1 的 check）。
    - 收到未知身份的内容事件时 MUST 持久化存储，MUST NOT 静默丢弃——丢弃是
      不可判定的单方面拉黑，且双方都不可观测。
    - 这类会话 MUST 归入「非联系人」分区：MUST NOT 触发系统推送、MUST NOT 计入
      未读总数或点亮未读标记、MUST NOT 播放提示音。分区入口 MAY 以次级样式
      （不进未读计数、不与未读同权重）显示本地条数——这是应用内提示，不是
      系统角标。
    - 会话协商与联系人表解耦：协商只决定投递地址集合（ap_set），不决定关系。
    - 接收方回复（或本机添加对方）后该会话 MUST 移出非联系人分区；这一转换由
      本地状态驱动，MUST NOT 依赖对方发送任何提示。

  发送方自限：会话建立前，发送方 SHOULD 只投递一条消息，后续发送 SHOULD 等到
  收到 answer 或对方回复。协议不禁止多投（投递资格与关系无关），但单方刷屏会
  让接收方唯一的人工发现入口失去可读性。

  单聊事件允许携带名片：§11.2 的 kind 白名单增加 20。发送方在会话建立前的
  首次投递（kind 22 或首条 kind 0）MUST 同时投递自己的 contact_card，使接收方
  具备回话地址与显示资料，不要求接收方事先持有发送方名片。
  名片验签失败 MUST 被忽略，且 MUST NOT 影响同批其他事件的处理。

  通知语义：

    - 「被添加」永不产生通知，两个方向对称：A 添加 B，B 不被通知；B 添加 A，
      A 不被通知。
    - 接收方无该身份联系人行、或该行为 passive 的单聊消息 MUST NOT 触发系统
      推送与未读角标。
    - 接收方主动建立关系（本机添加对方，或本机回复对方）后该行转 active，
      此后按通知规则推送（失焦 + 未静音 + 稳态才弹，启动补收不弹）。
    - 推送网关（§3.3）MUST NOT 承载「被添加」事件，MUST NOT 为非联系人来源的
      投递推送；载荷不含内容与会话标识。

  发送方诚实性：A 在收到 session_answer 之前会话停留 epoch=0，界面 MUST NOT
  显示「已送达」；接入点的暂存 ACK 只表示入队，不表示对方可见（§11.3）。

---

## 12. 状态机

### 12.1 房间

  created → active → archived → frozen
                    ↘ frozen

  created   创世条约已签名，尚无成员加入
  active    正常收发
  archived  只读（mode=readonly）
  frozen    完全停止

  转移条件：
    created → active    owner 发出第一条 kind=3 或 kind=0，
                        且条约内 k 个接入点两两处于 peer 状态
    active → archived   owner 发 archive(mode=0)
    active → frozen     owner 发 archive(mode=1)

### 12.2 成员

  invited → pending → joined → left
                   ↘ rejected
  joined → removed
  joined → role_changed → joined

  invited     token 已签发
  pending     已出示 token，等待审批（approval 模式）
  joined      已在条约与 MLS 中
  rejected    申请被拒或超时
  left        自己发 leave
  removed     被移除

### 12.3 邀请 token

  issued → pending → used
                  ↘ released
  issued → revoked
          → expired

### 12.4 接入点

  建交状态与房间委托状态是两套独立状态，不要混。接入点没有全局「已入邦联」状态。

  建交（按对维护，不是按接入点维护）：
    无关系 → invited → peer → unpeer

    无关系   两端各自运行，互不知道
    invited  一方发出 ap_invite，另一方尚未确认
    peer     双方各发一条 ap_peer，可互相代投与互查可达性
    unpeer   任一方发 ap_unpeer，边立即失效

    无关系 → invited   生成或收到 ap_invite
    invited → peer     出示邀请、交换公告、双方签发 ap_peer
    peer → unpeer      任一方签发 ap_unpeer
    unpeer → peer      重新走一次 ap_invite

  房间层（相对于某个房间）：
    未委托 → learner → active → retiring → retired

    learner    已被该房间条约新增，追赶中，不参与 quorum
    active     参与该房间的 quorum
    retiring   该房间 joint 过渡中
    retired    已从该房间移除

    未委托 → learner    owner 发条约修订（新增 ap_decl）
    learner → active     joint 过渡完成（§6.9 P3）
    active → retiring    rotation 提案通过
    retiring → retired   原子切换完成

  retired 只表示「不被这个房间委托」，不表示与任何接入点断交。
  同一个接入点可以同时是房间 A 的 active、房间 B 的 retired、房间 C 的 learner。

  条约新增 ap_set 的前置条件：k 个接入点 MUST 两两处于 peer 状态。
  不满足时 owner MUST NOT 提交该条约修订。

### 12.5 事件（单条）

  received → verified → tentative → solidified
                     ↘ rejected

  verified   签名、编码、因果引用均有效
  rejected   任一验证失败；保留原文以便审计，但不应用

---

## 13. 错误码

  0x01  BAD_ENCODING        非确定性 CBOR / 类型不符
  0x02  BAD_SIGNATURE       签名验证失败
  0x03  BAD_CERT            设备证书无效或过期
  0x04  SEQ_GAP             seq 跳跃（见下注）
  0x05  SEQ_FORK            同一 (writer, seq) 两个不同事件
  0x06  UNKNOWN_WRITER      事件来自条约外身份
  0x07  NOT_MEMBER          不在成员集合
  0x08  ROLE_DENIED         角色无权执行该操作
  0x09  OWNER_REQUIRED      该操作仅 owner 可做
  0x0A  LAST_OWNER          试图移除最后一个 owner
  0x0B  DELEGATE_PROTECTED  试图直接移除接入点
  0x0C  EPOCH_MISMATCH      commit 与条约 epoch 不一致
  0x0D  COMMIT_CONFLICT     同 epoch 已有胜出 commit
  0x0E  TOKEN_INVALID       token 不存在/过期/已用/已撤销
  0x0F  TOKEN_PENDING       已被占用（pending）
  0x10  APPROVAL_REQUIRED   需要 approver 放行
  0x11  QUOTA_EXCEEDED      配额超限
  0x12  ARCHIVED            房间已归档
  0x13  UNSUPPORTED_KIND    未知 kind（存储但不解释）
  0x14  BLOB_HASH_MISMATCH  媒体校验失败
  0x15  UNREACHABLE         无任何可达路径（终态，不重试）
  0x16  NO_PEER             与目标接入点无建交关系
  0x17  NOT_ATTACHED        收件人未在该接入点登记
  0x18  AP_BLOCKED          来源被该接入点拉黑
  0x19  BAD_PROOF           HTTP 持有证明缺失/签名无效/body 哈希不符/时钟偏差超限
  0x1A  TICKET_EXPIRED      HTTP 票据过期或无效；客户端应重新挑战
  0x1B  BLOB_CHUNK_GAP      媒体分片乱序/空洞/总长不符/重复片字节冲突（§2.4）

  0x15–0x18 是投递结果码。错误响应是请求级应答，MUST NOT 作为事件写入日志，
  也不消耗 writer seq。具体承载（连接级错误或独立 ap_reject 帧）尚未定，
  见 §16 G12。

  注：0x04 是客户端补齐请求的状态报告，AP MUST NOT 以此拒收事件（§5.3）。

---

## 14. 安全考虑

  1. 接入点可审查（拒绝盖章），不可伪造。这是 RFC 9420 明确的安全边界，
     不要试图用协议消除审查。
  2. owner 是治理单点。其密钥丢失导致房间停止演化；历史仍有效。
  3. 不做动态剔除离线节点：那会降低 quorum，等于给攻击者降阈值的手段。
  4. token 泄露即可被使用。靠一次性、短期、recipient_pub 绑定与撤销控制。
  5. 无域名身份意味着跨组织只能靠邀请。TOFU 风险必须显示在客户端。
  6. MLS 房间的媒体密钥只在 MLS 密文内传输，存储方只能看到密文；单聊与无 MLS
     的明文房间只有由公开输入派生的封装密钥（§9.2），接入点可解封，不构成 E2EE。
  7. 单聊无 finalize，因此没有跨设备的"确认顺序"，只能保证因果一致。
  8. 接入点零准入，因此「不可信」是默认假设，安全论证只能建立在「可替换」上。
     成员 SHOULD 归属至少两个不同运营方的接入点，并保留一个长期不变的锚点。
  9. 归属表就是社交图。接入点 MUST NOT 发布它，第三方也无法验证它；
     接入点说谎只能靠投递失败等事实结果暴露。
 10. 子网之间不通是常态。客户端 MUST 把不可达显示为终态，不得无限重试。
 11. 黑名单是驱逐，不是防御。身份生成零成本，被拉黑者换一对密钥即可回来；
     真正的前置成本只有房间邀请 token，单聊没有前置成本，只能限速。

---

## 15. 测试向量（应测项）

  线格式：
    1. 确定性编码：同一结构不同 key 顺序编码后字节相同
    2. 未知 key 被忽略而非拒绝
    3. 非最短整数编码被拒绝
    4. 签名域不包含 sig 字段

  事件：
    5. seq 跳跃的补齐
    6. 同一 (writer, seq) 分叉检测
    7. 幂等重发不产生状态变化

  条约：
    8. commit 与 policy 未绑定 → 拒绝
    9. 非 owner 写 policy → 忽略并标记
    10. 最后一个 owner 被移除 → 拒绝

  finalize：
    11. 同 ap_id 多次 finalize 只计一次
    12. quorum(k) 对 k=3,5,7,9 分别为 2,3,4,5
    13. checkpoint tree_size 回退被拒绝

  邀请：
    14. token 过期 / 已用 / 已撤销各自返回正确错误码
    15. pending 超时释放后可再次使用
    16. recipient_pub 不匹配时拒绝

  同步：
    17. RBSR 在对称差为 1 时只传 O(log n) 轮
    18. 新成员加入不接收历史事件

  媒体：
    19. hash 不匹配时拉黑该源并降级
    20. >64MiB 的对象带 oss 源 → 拒绝该源

  单聊：
    21. 仅直投可达（无 home AP 在线）时可收发；无任何可达路径时返回 0x15（验收项）
    22. 同 epoch commit 冲突按 hash 字典序收敛

### 15.1 向量文件

  具体字节见 [vectors-00.txt](vectors-00.txt)，由 crates/ao-vectors 生成，
  不是手写。实现 MUST 对该文件的每一行得出相同结果，否则视为不互操作。

  当前覆盖：确定性编码的接受与拒绝样本、一条完整事件（unsigned / id / sig /
  整条字节）、8 叶 Merkle 树的根与 inclusion、consistency 证明、
  checkpoint 判定的四种结果、quorum 表、per-writer 日志（空洞补齐、幂等重放、
  分叉隔离）、身份地址与设备证书/轮换、finalize 计数、邀请 token 状态机、
  邀请链接 aoi1 编解码与长度、会话 id 与 contact_card、attachment / redirect、
  创世条约（room_id 置零哈希）与条约结构校验、profile 与 org_attestation、
  receipt/typing、report、policy 与 commit 绑定成功/拒绝用例、房间状态机
  （policy 更新、非 owner 拒绝、commit 缺 policy、archived/frozen 闸门）、
  finalize 盖章的证书→ap_id→条约三段绑定、媒体 manifest 与 content payload、
  对象加密与密钥封装（含篡改拒绝）、媒体帧 32–34、两条取数规则、
  归属表/可达性/迁移指针、换届阶段机（learner→joint→switch→超时回滚）、
  order 线性化（因果链/并发/缺父）、Negentropy 指纹、JOIN/ROOM_SYNC/RECONCILE 帧、
  challenge 签名、welcome join_cursors、finalize 批量（batch 字段）、rotation abort、
  join grant/approve codec。

  RBSR 的索引、Negentropy 式区间指纹与差集缩小算法在 crates/ao-core/src/rbsr.rs；
  RECONCILE(24/25) 线格式与指纹样例见向量 [rbsr]/[frames]。

  尚未覆盖：kind=17 换届载荷的编解码、JOIN/token 表持久化的向量样例（实现已有，
  向量待补）—— 随对应模块补入。

  两个实现陷阱，写第二种实现前先看：

    - inclusion 与 consistency 的递归边界条件不同：RFC 9162 §2.1.3.1 是
      PATH(m < k) / (m >= k)，§2.1.4.1 是 SUBPROOF(m <= k) / (m > k)。
      混用会得到永远验不过的证明。
    - consistency 验证在 first 为 2 的幂时，MUST 先把 first_hash 插到证明头部
      （§2.1.4.2 第 2 步）。漏掉这一步只在某些 (m, n) 组合下失败。

---

## 16. 已知设计缺口与待决问题

本节是评审确认的缺口：线格式或语义尚未定义，或实现已选择但规范未承认。
它们不改变上文已规定的 MUST；实现者按条目状态判断能否互操作。

  G1  事件作用域缺失
      事件结构无 room_id/会话标识，签名域也不覆盖投递作用域；同一份签名事件
      字节可以被投放到不同房间/会话。客户端用本地 scope 列区分（先到者胜），
      AP 用帧内 room_id 区分。影响：跨作用域重放无法在协议层拒绝，离线验证
      无法判断事件属于哪个房间。方向：把 scope（room_id 或会话 id）纳入事件
      签名域并升 version，或为每个作用域定义独立 writer 子流。
      状态：已落地（event v1，2026-12-07）；scope 规则见 §5.1。

  G2  writer→member 的离线绑定缺失
      事件只带 writer（设备公钥），不带 device_cert。AP 靠本次连接的 HELLO
      证书把 writer 绑定到 member；绑定不落盘、不随事件分发，重启与 AP 间
      追平后丢失。影响：判据 3（任何成员独立验证每条消息的作者）在离线/第三方
      路径上不成立。方向：事件携带 device_cert（或可验证引用），并把绑定持久化。
      状态：已落地（event v1 内嵌证书；AP 在 push/replay 时从事件重建 writer→identity）。

  G3  多设备模型缺失
      没有 member→devices 注册表、设备枚举、设备列表事件与第二设备 bootstrap。
      现有实现每台设备各自生成独立 identity，装第二台等于新增成员；remove_member
      需要移除该身份下所有 leaf，但 owner 无从枚举。影响：多设备不可用，成员移除
      不彻底。方向：对标 Matrix /devices + /keys/query 或 Signal Sesame 的每设备
      子流。
      状态（2026-12-10）：已落地 —— kind=24 device_add（identity 签名、进房间日志，
      可携带 hint 与 KeyPackage）；客户端按房间维护 member→devices 设备表，落
      ao-client-native storage（kind=24 验签通过后写入，seq 不回退；老库首次读时
      从日志回填一次，回填不完整——sealed 打不开——时不落标记，下次读重试；语义仍
      以日志为准）；remove_identity 从该表枚举该身份的全部 leaf，一次 commit 覆盖；
      add_device 自助——已公告设备由其身份本人加进 MLS 组即可，无需房主，加他人
      设备仍限群主，条约成员不变。
      第二设备 bootstrap 已落地 —— 恢复码（identity seed 的 64 位 hex）导入空库设备：
      device seed 留本机，因此第二台是同一身份的不同设备；导入后按房间发出 kind=24
      公告，由该身份已有设备加进各房间 MLS 组，历史按 join_cursors 拉差集。
      未做 —— 设备移除 UI（设备列表只读）；二维码 / pairing；cross-signing。
      明确不做 —— 账号级 /devices 目录：设备枚举的作用域是房间，见 §3.2 与 §5.2
      的硬约束。
      定向代价 —— 设备行按房间重复（同一身份在 N 个房间就有 N 份设备表）；撤销按
      房间逐个 commit，每个房间一次 MLS 变更；恢复码把主身份种子复制到第二台设备，
      「主密钥离线保管」只对未导入的设备成立，配对方案（旧设备签新证书、只搬差集）
      仍未做。

  G4  同步域与 checkpoint 作用域
      设备级 seq 跨房间与单聊共享，但房间日志按 (room_id, writer, seq) 存储；
      checkpoint payload 无作用域字段。跨 AP 比较 tree_size 无意义（日志集合不同）。
      影响：checkpoint 的可比性、finalize 的 seen_root 含义、新 AP 追平对象都不确定。
      方向：明确 checkpoint 的 scope 并在 payload 中携带；同步按作用域分区。
      状态：welcome join_cursors 与 room_pull 初始游标已落地；checkpoint payload
      带 scope（房间 room_id，单聊全零），不同 scope 不比较，追踪器按
      (writer, scope) 隔离；kind=12 发布与互监判定已接线：接入点按 100 事件 /
      10 分钟发布（日志无变化时跳过），接收方判回退（拒绝并告警）、同 size 异
      root（split view 告警）、增长（本地副本同 size 时自建 consistency proof
      验证，验证通过才记录；否则只告警不记录）。

  G5  邀请 token 的跨 AP 状态
      规范要求 AP 维护并收敛，但未定义权威源与并发出示的仲裁；实现未接线、未持久化。
      同一 token 在多个入口 AP 并发出示可双花。方向：以房间日志的 join_request
      为唯一占用（§10.2 已写），AP 本地表降为缓存。状态：JOIN(26/27)、join_pending
      表与 owner join_approve 仲裁已落地；单次 grant 会拒掉同 token 的其他 pending。

  G6  邀请入口的可达性
      链接里的 ap_endpoint 是 32 字节 id，不是地址；纯 UDP 部署的 AP 只能靠
      http_hint 被引导。带 http_hint 的链接超过 280 字符目标。方向：明确「至少一个
      入口地址」约束与长度预算（§10.1 已写）。状态：规范已澄清，invite_link 只写
      32 字节 id + http_hint（实测 211 字符）；入口可达性已实测：经
      https://home-lab.aoao.app 出示 JOIN 得 pending、owner 查询并 approve 后再
      出示得 approved + policy_chain 验签，CREDENTIAL 提交亦成功。

  G7  joint 生效点与回滚
      换届的 joint→switch 由本地 72 小时计时回滚，不是日志事件推进；不同节点的
      回滚时刻可以不同。方向：对标 Raft joint consensus，把生效点写成日志条目
      （switch/abort 事件），本地计时只作提示。状态：已落地（日志驱动 + payload
      不再内嵌 sig，签名由事件承载）。

  G8  接入点之间的房间同步与建交语义冲突
      房间 k 个 AP 需要互相补齐副本、learner 需要追平，但建交（§10.5）只授予
      代投与可达性查询，不授予内容可见性；实现没有任何 AP↔AP 房间事件同步帧。
      方向：为「同房间委托」增加独立的、按 room_id 限定的同步授权，而不是扩大
      建交语义。状态：已落地（ROOM_SYNC 授权/摄入 + AP 主动调度），
      ROOM_SYNC_REPLY 经 sync_from_peer 摄入本地日志；learner 追平走同一路径，
      后台任务按 treaty.ap_decl 与已知 hint 定期对账并补副本。

  G9  新成员的条约链不可验证
      新成员只拿最新条约，不拿 policy 历史，无法验证 version 链与 owner 变更。
      影响：判据 3/4 在治理面弱化；owner 可以给不同新成员不同条约。方向：加入时
      附条约 version 链或 checkpoint 证明（对标 Matrix send_join 的 auth_chain）。
      状态：已落地（JOIN_REPLY 携带 policy_chain，客户端逐版验签并与 welcome 条约
      比对；链缺失时保持旧行为，room_policy_chain 为空即表示未验证）；客户端
      JOIN 流程已接线：request_join 逐入口出示（入口地址缺失显式报错、approved
      链先验后存），owner/admin 侧 grant_invite_link 写 kind=6 登记 token，
      pending/approved 状态落盘。

  G10 确定性线性化算法未定义
      正文只说「因果 DAG + 确定性 tie-break」，没有给出算法；design-notes 的
      「按 writer 字典序再按 seq」若作为全局排序键会破坏因果序。实现按
      (writer, seq) 字典序展示。方向：写死 causal sort（拓扑序 + 并发 tie-break），
      并进测试向量。状态：已落地（order.rs；客户端展示已接入 linearize）。

  G11 RBSR 线格式与指纹安全
      评审时指纹为 XOR(SHA-256(writer||seq))，线格式未定义、无调用方；
      XOR 指纹可在 256 位域上构造碰撞（高斯消元），恶意对端可让区间被误判一致。
      方向：写死线格式与参数；差集应用前逐条验签；不可信对端用加法模 2^256
      或随机化分片。状态：已落地（指纹/线格式/差集 + 多轮下钻：接入点对 ≤t
      区间直接回 idlist，调度侧按本地中位数递归切分，终局按每个 writer 最早
      缺失 seq 补拉；共享前缀不重发）。

  G12 请求级鉴权与错误承载
      PULL 未要求 recipient==连接身份（PULL_ACK 有）；错误响应承载未定；
      HTTP 的 CHALLENGE 未由 AP 签名，客户端无法验证服务端 AP 身份（TOFU）。
      方向：PULL 加同一约束（§11.3 已写）；定义 ap_reject 帧；CHALLENGE 加
      签名或把 ap_id 绑定进 PROOF。状态：PULL、CHALLENGE 签名与客户端 pin 验签
      均已落地；错误复用 ERROR(5)。

  G13 finalize 的成本模型
      finalize 作为普通事件进入日志，每条消息产生 k 条事件；k=9 时放大 9 倍，
      且所有人同步这些事件。方向：批量盖章（一棵子树一个 finalize）或让
      finalize 不进入房间日志（独立可验证收据，对标 SCT 不进日志）。状态：
      已定批量盖章（§7.1 field 4 batch，§7.2 展开计数）；已落地（每批最多 65 条
      事件一条 finalize，测试 9 行替代 24 行）。

  G14 联系人链接的解析未定义
      aoi1 kind=3 的链接能生成（client.rs 的 invite_link），但接收侧解析既没有
      规范也没有实现：request_join 与 grant_invite_link 见到 kind=3 直接拒绝
      （ao-client-core/src/client.rs:3986、4139）。影响：没有房间关系时无法通过
      链接交换名片，只剩旁路手工贴名片字节这一条路，「加好友必须交换名片」
      在协议上缺一条落地通道。方向：定义接收方凭链接取回邀请方签名名片的最小
      流程，并明确名片由谁交付——候选一是入口接入点在单次 token 校验后释放
      邀请方名片，候选二是邀请方客户端收到请求后直投名片；两者都需要新帧或
      新 kind，且都 MUST NOT 让接入点成为可列举的联系人目录。
      状态：未定（2026-12-16）。

---

## 17. 参考

  RFC 2119  关键词
  RFC 8610  CDDL
  RFC 8949  CBOR（确定性编码 §4.2）
  RFC 9420  MLS
  RFC 9750  MLS Architecture
  RFC 9162  Certificate Transparency v2（Merkle 日志）
  RFC 7250  Raw Public Keys（TLS）

  参考实现（非规范）：
    iroh       https://github.com/n0-computer/iroh        QUIC 传输
    OpenMLS    https://github.com/openmls/openmls         RFC 9420 实现
    rustls     https://github.com/rustls/rustls           TLS
