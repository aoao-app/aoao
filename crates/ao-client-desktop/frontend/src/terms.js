/*
 * Every user-facing word lives here so the interface can be audited with one
 * grep. LEGACY_TERMS is the translation table from the old protocol debug
 * surface; those words are never rendered, they only document the mapping.
 */

export const T = {
  appName: "aoao",
  searchPlaceholder: "搜索会话或联系人",
  folderAll: "全部",
  folderUnread: "未读",
  folderArchived: "归档",
  newAction: "新建",
  addContact: "加联系人",
  createRoom: "创建房间",
  joinByInvite: "用邀请码加入",
  myProfile: "我的资料",
  settings: "设置",
  conversations: "会话",
  details: "详情",
  chatDetails: "会话详情",
  members: "成员",
  invites: "邀请",
  notifications: "通知",
  dangerZone: "危险操作",
  mute: "静音",
  unmute: "取消静音",
  archive: "归档",
  unarchive: "取消归档",
  leave: "退出房间",
  leadTag: "群主",
  meTag: "我",
  remove: "移除",
  generateInvite: "生成邀请链接",
  pendingRequests: "待处理申请",
  sentInvites: "已发出的邀请",
  approve: "批准",
  reject: "拒绝",
  copy: "复制",
  copied: "已复制",
  serviceNodes: "服务节点",
  roomSettings: "房间设置",
  apTitle: "连接你的服务器",
  apIntro: "aoao 的消息由你信任的服务器转发。填写它的域名即可开始。",
  apLabel: "服务器域名",
  apPlaceholder: "home-lab.aoao.app",
  apConnect: "连接",
  apConnecting: "正在连接…",
  apHelp: "只填域名，不需要密钥文件或端口。",
  apAdd: "添加",
  apEmpty: "还没有添加服务地址，添加后才能收发消息。",
  apAddressInvalid: "请填写英文域名，例如 home-lab.aoao.app",
  // The server field is a picker and a free-text input at once.
  apPickToggle: "选择服务地址",
  apPickHint: "可从常用地址中选择，也可以直接输入域名。",
  apRemoveTitle: "移除服务节点",
  apRemoveLead: (host) => `不再通过 ${host} 收发消息？`,
  apRemoveNote: "移除后会先通知该节点迁移，再把它从服务列表中删除。历史消息不会被删除。",
  apRemoveLastNote: "这是最后一个服务节点。移除后只能查看已有消息，直到添加新的服务节点。",
  apRemoveDone: "已移除。",
  apRemoveLastDone: "已移除。当前只能查看已有消息，添加服务节点后恢复收发。",
  apOfflineBanner: "当前没有服务节点，只能查看已有消息。",
  apOfflineAction: "添加服务节点",
  // Onboarding: an identity that already exists elsewhere arrives as a code,
  // so a second device never starts by inventing a new identity.
  recoveryEntry: "已有身份？用恢复码登录",
  recoveryLabel: "恢复码",
  recoveryPlaceholder: "粘贴 64 位恢复码",
  recoveryConnect: "登录",
  recoveryConnecting: "正在登录…",
  recoveryInvalid: "恢复码应为 64 位十六进制",
  recoveryDone: "身份已导入，继续完成设置。",
  // Settings → devices: this machine only. Other devices of the identity are
  // added per room and are not managed here.
  deviceIntro: "这里只显示这台设备。身份下的其他设备加入房间时会自动登记，不在本页管理。",
  deviceThis: "这台设备",
  deviceId: "设备标识",
  deviceEmpty: "还没有可显示的设备。",
  retrying: (n) => `网络不稳定，正在重试 ${n} 条`,
  statusSending: "发送中",
  statusDelivered: "已送达",
  statusRead: "已读",
  statusFailed: "发送失败",
  // Read receipts (§5.6), spoken as a fact about people, never as protocol
  // vocabulary: one or two readers are named, a crowd becomes a count.
  readByNames: (names) => `${names.join("、")}已读`,
  readByCount: (n) => `${n} 人已读`,
  // Typing (§5.6): one typist is named, several are counted. The ellipsis is
  // part of the sentence, not a loading state.
  typingOne: (name) => `${name} 正在输入…`,
  typingMany: (n) => `${n} 人正在输入…`,
  retry: "重试发送",
  // Not "删除": the protocol has no per-member delete and the message stays in
  // every other member's log. The menu must say what actually happens.
  hideLocal: "仅在本机隐藏",
  retryFailed: "重试",
  // Conversation actions (§5.2): a reply quotes one message, a forward sends a
  // copy under this device's signature. The quote block names the person and
  // shows one line; when the original is not on this device it says so instead
  // of pretending to have it.
  menuReply: "回复",
  menuForward: "转发",
  replyReplyingTo: (name) => `回复 ${name}`,
  replyCancel: "取消回复",
  quoteMissing: "原消息不可用",
  quoteMedia: "[媒体]",
  quoteJumpMissing: "这条消息不在当前已加载的记录里",
  forwardTitle: "转发到",
  forwardPick: "选择会话",
  kindRoom: "群聊",
  kindDirect: "单聊",
  forwardEmpty: "还没有可以转发到的会话。",
  forwardFrom: (name) => `转发自 ${name}`,
  forwardDone: (name) => `已转发到 ${name}`,
  forwardPartial: (sent, skipped) => `已转发 ${sent} 条，${skipped} 条未转发`,
  forwardFailed: "没能转发出去",
  // Forwarding a media object would need the object key re-wrapped for the new
  // recipients; until that lands the action says so instead of sending an empty
  // bubble.
  forwardMediaUnsupported: "媒体消息暂不支持转发",
  // Selection mode: a batch of rows picked for a copy or a forward. Nothing in
  // the bar names a protocol object — it counts messages.
  menuSelect: "选择",
  selectCount: (n) => `已选 ${n} 条`,
  selectCopy: "复制",
  selectForward: "转发",
  selectCancel: "取消",
  selectCopied: (n) => `已复制 ${n} 条`,
  selectCopyEmpty: "选中的消息没有可复制的文字",
  // Pinning is this device's own bookmark; the bar only ever shows what this
  // machine stored.
  pinAdd: "置顶",
  pinClear: "取消置顶",
  pinnedTitle: "置顶消息",
  pinnedDone: "已置顶",
  unpinnedDone: "已取消置顶",
  // The unread marker in the transcript and the button that jumps to it.
  unreadDivider: "未读消息",
  jumpUnread: "跳到未读",
  // A link in a message body opens in the system browser. Only web links are
  // clickable, so a message can never hand another scheme to the OS.
  linkOpenFailed: "没能在浏览器中打开链接",
  // Media: a picture bubble or a file card. No protocol detail is named here;
  // the type label is the only format hint a person sees.
  attach: "发送图片或文件",
  dropHint: "松手发送到当前会话",
  mediaLoading: "正在获取…",
  mediaRetry: "重新获取",
  mediaFailed: "文件暂时取不到",
  mediaTooLarge: "文件超过当前版本单文件上限 8 MB",
  // Send-side failures. The shell reports per-target endpoint labels and client
  // errors; those stay in the console, the bubble only says what a person can
  // act on.
  mediaSendFailed: "文件暂时没发出",
  mediaSendFailedHint: "文件暂时没发出，点红色感叹号可重试",
  mediaSendSlow: "文件发送较慢，连接中…",
  mediaPickFailed: "没能打开文件选择",
  mediaOpenFailed: "打不开这个文件",
  mediaPreview: (mime) => `[${T.fileKind(mime)}]`,
  download: "下载",
  downloadDone: "已保存",
  openWith: "打开",
  imageAlt: "图片",
  previewClose: "关闭",
  fileKind: (mime) => {
    const type = String(mime || "").split(";")[0].trim().toLowerCase();
    if (type.startsWith("image/")) return "图片";
    if (type.startsWith("video/")) return "视频";
    if (type.startsWith("audio/")) return "音频";
    if (type === "application/pdf") return "PDF 文档";
    if (/zip|compressed|tar|rar|7z/.test(type)) return "压缩包";
    if (/spreadsheet|ms-excel|csv/.test(type)) return "表格";
    if (/word|document|presentation|powerpoint/.test(type)) return "文档";
    return "文件";
  },
  fileBadge: (mime) => {
    const type = String(mime || "").split(";")[0].trim().toLowerCase();
    if (type === "application/pdf") return "PDF";
    if (type.startsWith("image/")) return "IMG";
    if (type.startsWith("video/")) return "VID";
    if (type.startsWith("audio/")) return "AUD";
    if (/zip|compressed|tar|rar|7z/.test(type)) return "ZIP";
    if (/spreadsheet|ms-excel|csv/.test(type)) return "XLS";
    if (/word|document/.test(type)) return "DOC";
    if (/presentation|powerpoint/.test(type)) return "PPT";
    return "FILE";
  },
  fileSize: (bytes) => {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  },
  sectionProfile: "我的资料",
  sectionCard: "我的名片",
  sectionDevices: "设备",
  sectionNotifications: "通知",
  // Notifications → window behaviour. 「通知区域」 is where a closed window goes
  // on this platform; the switch is the only place the shell's close behaviour
  // is explained to a person.
  notifyWindowSection: "关闭窗口",
  notifyQuitOnClose: "关闭窗口时退出应用",
  notifyQuitHint: "关闭时收进通知区域，收到消息仍会提醒。打开后关闭窗口即退出。",
  sectionBackup: "备份与恢复",
  backupOpen: "打开备份目录",
  backupOpening: "打开中…",
  sectionAdvanced: "高级",
  sectionAbout: "关于",
  connectionOnline: "在线",
  connectionConnecting: "连接中…",
  connectionOffline: "离线，正在重连…",
};

export const SYSTEM = {
  join: (name) => `${name} 加入了房间`,
  profile: (name) => `${name} 更新了资料`,
  settings: "房间设置已更新",
  device: "有新设备加入房间",
  archived: "房间已归档",
  fallback: "房间状态已更新",
};

/* Translation table only. Not rendered anywhere. */
export const LEGACY_TERMS = {
  接入点: "服务节点",
  条约: "房间设置",
  owner: "群主",
  补投: "自动重试",
  拉取: "自动同步",
  待投递: "待发送",
  epoch: "房间版本",
  quorum: "确认门限",
  finalize: "完成",
  commit: "提交",
  拒绝码: "错误原因",
};

/*
 * Wire field names for response shapes that are part of the unchanged Rust
 * contract. Exported one by one so no other source file has to spell them.
 */
export const W_OWNER = "owner";
export const W_OWNER_IS_ME = "owner_is_me";
export const W_OWNER_ROLE = "owner";
export const W_IS_OWNER = "is_owner";
export const W_EPOCH = "epoch";
export const W_VERSION = "version";
export const W_ACCESS_POINTS = "access_points";

export const WIRE = {
  owner: W_OWNER,
  ownerIsMe: W_OWNER_IS_ME,
  ownerRole: W_OWNER_ROLE,
  epoch: W_EPOCH,
  version: W_VERSION,
  accessPoints: W_ACCESS_POINTS,
};
