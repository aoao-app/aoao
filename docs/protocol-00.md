# aoao 协议 — 草案 00

状态：草案（Draft 00），随实现同步演进，尚未经独立实现互操作验证。
日期：2026-12-02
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

    CHALLENGE(17)   nonce（32 字节）、expires_at、ap_time、ap_id；一次性，默认 30 秒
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
    3. device_pub 与握手的 endpoint id 一致

  任一失败即拒绝连接，不降级为"仅警告"。

  HTTP 承载没有 endpoint id：第 3 条由 §2.2.1 的 PROOF 替代，PROOF 的签名公钥必须等于
  device_pub。QUIC 承载不变。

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
  join_request（§10.4）或按关系直接交换。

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

  签名字段总是结构中的最后一个 key，且不参与自身签名：

    sig = Ed25519_sign(sk, canonical(structure_without_sig_field))

  验证方重建 structure_without_sig_field，编码后验证。

  未知 key 参与签名：验证方 MUST 用收到的完整结构（去掉 key 7）重新编码后验签，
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
    0: uint,           ; version = 0
    1: pubkey,         ; writer：设备公钥
    2: uint,           ; seq：该 writer 日志内单调递增，从 0 开始
    3: [* event_ref],  ; parents：写入时已见的前驱
    4: uint,           ; kind
    5: bstr,           ; payload：kind 特定的 CBOR
    6: timestamp,      ; client_time：仅用于展示，禁止用于排序
    7: signature,
  }

  event_ref = {
    0: pubkey,         ; writer
    1: uint,           ; seq
  }

  parents 的语义：本事件写入时，writer 已在本地看到的其他 writer 的最新 seq。
  它构成因果边。MUST 只引用已存在于本地的引用。

### 5.2 kind

  0   content          应用消息（payload 为 MLS PrivateMessage 或明文控制）
  1   proposal         MLS Proposal
  2   commit           MLS Commit + 条约修订（绑定，见 6.4）
  3   policy           条约修订（owner 签名）
  4   receipt          送达/已读回执
  5   retention_hint   发送方对保留期的期望
  6   invite_grant      邀请 token 的登记
  7   join_request      加入申请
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
  30  sealed            房间密文事件：payload 为 MLS PrivateMessage，明文是内层信封
                        {kind, body}，外层 kind 隐去真实类型（§8）
  31  commit            房间 MLS commit：现有成员拉取后合并，跟随 epoch 变更（§8.3）

  未知 kind MUST 被存储并转发（前向兼容），但 MUST NOT 被应用层解释。

### 5.3 日志

  每个 writer 只有一个设备级 seq 空间：单聊事件与房间事件共用，seq 严格 +1。
  因此任一通道的可见日志允许出现空洞——洞里是另一通道占用过的 seq。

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

  一条 receipt 可以覆盖多条事件（「已读到这里」），但 MUST 只引用该 writer
  已存在于本地的引用。multi-device 时 3 字段指明是哪台设备读的。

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
  }

  条约全量传输，不做增量 diff。修订时 version + 1，发新的完整条约。

  ap_set 的有效性前置条件：k 个接入点 MUST 两两处于 peer 状态（§10.5、§12.4）。
  owner 提交涉及 ap_decl 的修订前 MUST 逐对校验（校验方式见 §10.7）；任何一对不通即拒绝提交。

### 6.2 谁可以写条约

  只有 owner 可以写 kind=3（policy）事件。
  其他成员写的 kind=3 MUST 被忽略，并记录为违规（不做惩罚，只做标记）。

  例外：kind=17（rotation，接入点换届）可以由任何成员发起。

### 6.3 三类修订

  快政策（join_policy、misc）：
    owner 单签即生效，不需要 finalize，不需要 joint。理由：紧急止血要秒级。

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
      0: uint,    ; type：0=propose, 1=ready, 2=ready_ack, 3=joint_enter
      1: bstr,    ; body：该 type 的 canonical CBOR
    }

    propose   = { 0: hash32 room_id, 1: [* pubkey] old_set, 2: [* pubkey] new_set,
                  3: tstr reason, 4: timestamp deadline, 5: signature }
                ; 任何成员可签，不限于 owner
    ready     = { 0: hash32 proposal_id, 1: pubkey ap_id, 2: uint epoch,
                  3: uint tree_size, 4: hash32 root, 5: signature }
                ; 新接入点在追平后签
    ready_ack = { 0: hash32 proposal_id, 1: pubkey by_ap, 2: pubkey ready_ap,
                  3: hash32 root, 4: signature }
                ; 现任接入点比对 root 后签，每个新接入点至少一个 ack
    joint_enter = { 0: hash32 proposal_id, 1: uint epoch, 2: timestamp at,
                    3: signature }            ; owner 签

    proposal_id = SHA-256(canonical(propose))，含签名，防止提案被改写。

  一次只换一个接入点：new_set 与 old_set 大小相等，对称差恰好一对
  （一个离开、一个加入）。多换必须串行多次提案。

  joint 期间 finalize 的计算规则：旧集与新集各自都要达到 quorum(k)，两个条件
  同时满足才算固化。joint 超过 72 小时未切换，本地自动回滚到旧集 —— 回滚不需要
  任何事件，是各客户端的本地判定，因此不存在「卡在过渡态」。
  切换本身由一条 Commit 与对应 policy 事件（§6.4）共同完成，不单独发 kind=17。

---

## 7. finalize 与固化

### 7.1 结构

  finalize_payload = {
    0: hash32,     ; event_id：被确认的事件
    1: uint,       ; epoch：确认时的房间 epoch
    2: hash32,     ; seen_root：该接入点当时的日志 Merkle 根
    3: pubkey,     ; ap_id：签章接入点
  }

  finalize 事件本身是一条普通事件：kind=11，writer = 该接入点的设备公钥。
  它因此走正常的日志与同步通道，不需要单独的协议。

### 7.2 quorum

  k = 条约里 ap_decl 的数量。
  quorum(k) = floor(k/2) + 1。

  一条事件获得 quorum 个来自不同 ap_id 的 finalize 即固化。

  MUST 按 ap_id 去重。同一接入点的多个 finalize 只计一次。
  MUST 验证 finalize 的 writer 设备证书属于该 ap_id。

### 7.3 checkpoint

  checkpoint_payload = {
    0: uint,       ; tree_size
    1: hash32,     ; root（RFC 9162 Merkle 根）
    2: uint,       ; epoch
  }

  接入点定期（默认每 100 条事件或每 10 分钟）发布 kind=12 事件。

  收到其他接入点的 checkpoint 时：
    - tree_size 小于本地已记录的该接入点最大 tree_size → 拒绝并告警（回退攻击）
    - 同 tree_size 不同 root → 立即告警（split view）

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

  同步使用范围集合协调（range-based set reconciliation）：

  - 记录排序键： (writer_bytes, seq)，按字节序
  - 区间指纹：对区间内所有事件 ID 做 XOR 或多项式哈希（实现自选，但 MUST 确定性）
  - 递归下钻，只传输不匹配区间
  - 阈值 t：区间内条目少于 t 时直接发送条目，不再切分（默认 t = 64）

  通信量应为 O(对称差)，轮次 O(log n)。

### 8.3 加入

  新成员加入 MUST NOT 接收历史。
  加入时只交换：
    - 最新条约
    - MLS GroupInfo
    - ratchet_tree
    - 当前 epoch 之后的事件

  代价：新成员看不到加入前的内容。这是已定取舍，不是缺陷。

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
    3: hash32,        ; key_id（加密密钥的引用）
    4: [* source],    ; 取数提示，按优先级
    5: uint,          ; nonce 长度（用于解密，当前固定 12）
  }

  source = {
    0: uint,          ; type：0=peer, 1=delegate, 2=oss
    1: bstr,          ; addr（peer: endpoint_id；delegate: ap_id；oss: URL）
    2: uint,          ; expires（0 = 不过期；oss 必须非 0）
  }

  manifest 作为 kind=0 事件的 payload 附属字段传输（在 MLS 密文内）。

### 9.2 加密

  每对象一把随机 32 字节密钥，ChaCha20-Poly1305，随机 12 字节 nonce。
  密钥用房间的 MLS exporter 封装后随 manifest 传输。
  存储方（含 OSS）只能看到密文与大小。

  MUST NOT 用同一密钥加密两个对象。
  MUST NOT 把密钥写入 URL 或对象 key。

### 9.3 取数

  按 sources 顺序尝试：peer → delegate → oss。
  成功后 MUST 做 BLAKE3 校验；失败即丢弃、拉黑该源、降级到下一个。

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

  链接里的 ap_endpoint 是「房间入口」，不是被邀请者的 home AP。
  加入后成员 MUST 自己选 home AP 才能被联系（§10.6）。

### 10.2 token 生命周期

  issued → pending（出示后 10 分钟） → used（external join 完成）
                                      → released（pending 超时）
                                      → revoked（invite_revoke）

  状态由接入点维护；多个接入点之间通过事件同步收敛。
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

  approval 模式下，出示 token 只产生 join_request：

  join_request_payload = {
    0: hash32,     ; request_id = SHA-256(room_id || requester_pub || token_hash)
    1: hash32,     ; token_hash
    2: pubkey,     ; requester_pub
    3: bstr,       ; profile（自签名 profile 事件）
    4: timestamp,  ; requested_at
  }

  approver 签 join_approve（只含 request_id + sig）后，接入点放行。
  默认 1-of-N；N-of-M 为可选项。

  MUST NOT 在 join_request 中加入申请理由等自由文本字段。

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

  建立会话时双方交换 contact_card：

  contact_card = {
    0: pubkey,     ; member
    1: [* bstr],   ; home_ap_endpoints（含锚点）
    2: bstr,       ; push_endpoint（可选）
    3: uint,       ; version
    4: timestamp,  ; updated_at
    8: bstr,       ; key_package（可选，MLS KeyPackage；随名片分发，§8.3）
    5: signature,
  }

  contact_card 按关系分发，MUST NOT 发布到公开位置。

### 11.2 事件

  复用 §5 的事件结构，但 kind 只允许 0/1/2/4/5。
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

  接收方上线后并发连全部 home AP，各取 checkpoint，选 tree_size 最大者为同步源，
  其余用 RBSR 合并差集。任一 AP 成功即可推进，其余降为备用。

  暂存由接收方的 home AP 承担：消息在其上短期保留。接收方处理完一批事件后
  发送 PULL_ACK 确认进度：

    pull_ack = {
      0: recipient,   ; 必须是连接认证的 identity
      1: cursors,     ; [(writer, next_seq)]，语义同 PULL
    }
    pull_ack_reply = { 0: acked }   ; 本次新标记为已送达的投递条数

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
  0x04  SEQ_GAP             seq 跳跃且中间事件不可得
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

  0x15–0x18 是投递结果码。承载方式（是否使用独立的 ap_reject 消息）
  尚未定。在此之前只能附着于连接级错误或应用层事件。

  错误响应为普通事件（kind=0，明文控制 payload），不建立独立错误通道。

---

## 14. 安全考虑

  1. 接入点可审查（拒绝盖章），不可伪造。这是 RFC 9420 明确的安全边界，
     不要试图用协议消除审查。
  2. owner 是治理单点。其密钥丢失导致房间停止演化；历史仍有效。
  3. 不做动态剔除离线节点：那会降低 quorum，等于给攻击者降阈值的手段。
  4. token 泄露即可被使用。靠一次性、短期、recipient_pub 绑定与撤销控制。
  5. 无域名身份意味着跨组织只能靠邀请。TOFU 风险必须显示在客户端。
  6. 媒体密钥只在 MLS 密文内传输；存储方只能看到密文。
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
    21. 无接入点时仍可收发（验收项）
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
  finalize 盖章的证书→ap_id→条约三段绑定、媒体 manifest 与两条取数规则、
  归属表/可达性/迁移指针、换届阶段机（learner→joint→switch→超时回滚）。

  RBSR 的索引、区间指纹与差集缩小算法在 crates/ao-core/src/rbsr.rs，
  仅本地算法（含轮次与传输量断言）；线格式随 ao-transport 补入。

  尚未覆盖：kind=17 换届载荷的编解码、邀请审批与 token 表持久化 —— 随对应模块补入。

  两个实现陷阱，写第二种实现前先看：

    - inclusion 与 consistency 的递归边界条件不同：RFC 9162 §2.1.3.1 是
      PATH(m < k) / (m >= k)，§2.1.4.1 是 SUBPROOF(m <= k) / (m > k)。
      混用会得到永远验不过的证明。
    - consistency 验证在 first 为 2 的幂时，MUST 先把 first_hash 插到证明头部
      （§2.1.4.2 第 2 步）。漏掉这一步只在某些 (m, n) 组合下失败。

---

## 16. 参考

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
