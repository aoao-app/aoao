<script setup>
import { computed } from "vue";
import { hasDirectoryContent, openDialog, state } from "../store.js";

const firstRun = computed(() => !hasDirectoryContent.value);
</script>

<template>
  <section class="empty" aria-label="空状态">
    <div class="empty-card">
      <template v-if="firstRun">
        <h1>aoao 没有用户目录</h1>
        <p>
          没有账号搜索，也没有可浏览的名单。关系只能通过名片或邀请码建立：
          先交换名片，才能收发消息；加入房间需要邀请码与 owner 审批。
        </p>
        <div class="empty-actions">
          <button class="primary" @click="openDialog('card')">出示我的名片</button>
          <button @click="openDialog('add-contact')">粘贴对方名片</button>
          <button class="ghost" @click="openDialog('join')">用邀请码加入</button>
        </div>
        <ul class="feature-list">
          <li>名片只包含身份地址与自己登记的接入点，不含手机号或邮箱。</li>
          <li>房间即条约：成员、角色与加密策略都写在签名条约里。</li>
          <li>消息默认端到端加密；加密状态显示在房间头部，不逐条征询。</li>
        </ul>
      </template>
      <template v-else>
        <h1>选择一个会话</h1>
        <p>从左侧打开联系人单聊或房间。详情、成员、设备、接入点与条约都在右侧抽屉里。</p>
        <div class="empty-actions">
          <button @click="openDialog('card')">出示我的名片</button>
          <button class="ghost" @click="openDialog('add-contact')">粘贴对方名片</button>
        </div>
      </template>

      <p v-if="state.previewMode" class="muted small" style="margin-top: 22px">
        预览模式：页面运行在浏览器里，数据为示例，不代表真实客户端状态。
      </p>
    </div>
  </section>
</template>
