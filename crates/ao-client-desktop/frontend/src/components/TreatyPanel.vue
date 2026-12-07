<script setup>
import { computed, onMounted, ref, watch } from "vue";
import {
  displayName,
  exportRoom,
  loadTreaty,
  openDialog,
  prefs,
  roomName,
  savePrefs,
  toast,
} from "../store.js";

const props = defineProps({ roomId: { type: String, required: true } });

const treaty = ref(null);
const busy = ref(false);

const joinText = computed(() =>
  treaty.value?.join_mode === "approval"
    ? `需审批（${treaty.value.approvers || 0} 位审批人）`
    : "开放加入",
);

async function load() {
  try {
    treaty.value = await loadTreaty(props.roomId);
  } catch (e) {
    toast(`加载条约失败：${e}`, "error");
  }
}

async function onExport() {
  busy.value = true;
  try {
    const path = await exportRoom(props.roomId);
    toast(`已导出：${path}`);
  } catch (e) {
    toast(`导出失败：${e}`, "error");
  } finally {
    busy.value = false;
  }
}

onMounted(load);
watch(() => props.roomId, load);
</script>

<template>
  <div class="panel-section">
    <h3>条约</h3>
    <p v-if="!treaty" class="muted small">正在加载…</p>
    <div v-else class="stack">
      <div class="kv">
        <span class="k">房间</span><span class="v">{{ roomName(treaty.room_id) }}</span>
        <span class="k">owner</span>
        <span class="v">
          {{ displayName(treaty.owner) }}
          <span v-if="treaty.owner_is_me" class="pill owner">我</span>
        </span>
        <span class="k">条约版本</span><span class="v">{{ treaty.version }}</span>
        <span class="k">密钥纪元</span><span class="v">{{ treaty.epoch }}</span>
        <span class="k">加入策略</span><span class="v">{{ joinText }}</span>
        <span class="k">成员</span><span class="v">{{ treaty.members.length }} 位</span>
        <span class="k">接入点</span><span class="v">{{ treaty.access_points?.length ?? 0 }} 个</span>
        <span class="k">加密</span><span class="v">端到端加密已开启（房间级）</span>
        <span class="k">状态</span>
        <span class="v">{{ treaty.archived ? "已归档（政策冻结）" : "正常" }}</span>
      </div>

      <div class="note">
        条约是签名文档：成员、角色、加入策略与接入点都写在里面。导出只包含条约与事件原始字节，
        不含任何密钥。
      </div>

      <div class="row">
        <button class="primary" :disabled="busy" @click="onExport">导出条约与历史</button>
        <button v-if="treaty.owner_is_me" class="ghost" @click="openDialog('backup')">
          owner 密钥备份
        </button>
      </div>

      <div v-if="treaty.owner_is_me" class="panel-section" style="margin-top: 6px">
        <h3>owner 交接</h3>
        <p class="muted small">
          交接需要双人确认与新的条约版本；当前客户端版本尚未开放该入口，避免误操作导致房间停止演化。
        </p>
        <button class="ghost small" disabled>交接 owner（未开放）</button>
      </div>

      <p v-if="!treaty.owner_is_me" class="muted small">
        你不是 owner：不能移除成员、添加邀请或交接房间。owner 长期不可达时，政策可能停止更新。
      </p>

      <div class="panel-section" style="margin-top: 8px">
        <h3>通知</h3>
        <label class="checkline">
          <input
            type="checkbox"
            :checked="Boolean(prefs.mutedRooms[treaty.room_id])"
            @change="
              prefs.mutedRooms[treaty.room_id] = $event.target.checked;
              savePrefs();
            "
          />
          <span>静音这个房间</span>
        </label>
        <p class="muted small">通知内容默认隐藏，只提示有新消息；静音后不提示。</p>
      </div>
    </div>
  </div>
</template>
