<script setup>
import BaseDialog from "./BaseDialog.vue";
import EndpointsPanel from "./EndpointsPanel.vue";
import { closeDialog } from "../store.js";
</script>

<template>
  <BaseDialog
    title="我的接入点"
    lead="归属接入点决定别人往哪里投递。登记与更换都在这里，协议字段只在本页出现。"
    width="560px"
    @close="closeDialog"
  >
    <EndpointsPanel />
    <template #actions>
      <button class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
