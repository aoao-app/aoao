<script setup>
import { computed } from "vue";
import { openDialog, state } from "../store.js";
import { T } from "../terms.js";

const hasAny = computed(() => state.rooms.length > 0 || state.contacts.length > 0);
</script>

<template>
  <section class="empty" :aria-label="T.emptySelect">
    <div class="empty-hero">
      <div class="empty-mark" aria-hidden="true">aoao</div>
      <h1>{{ hasAny ? T.pickConversation : T.startFirstChat }}</h1>
      <p v-if="hasAny">{{ T.pickConversationHint }}</p>
      <p v-else>{{ T.startWithCard }}</p>
      <p v-if="state.connection !== 'online'" class="muted small">
        {{ state.connection === "connecting" ? T.connectionConnecting : T.connectionOffline }}
      </p>
    </div>

    <div v-if="!hasAny" class="empty-actions" role="group" :aria-label="T.startActions">
      <button class="primary" @click="openDialog('add-contact')">{{ T.addContact }}</button>
      <button @click="openDialog('new-room')">{{ T.createRoom }}</button>
      <button @click="openDialog('join')">{{ T.joinByInvite }}</button>
    </div>
  </section>
</template>
