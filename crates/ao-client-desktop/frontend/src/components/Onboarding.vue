<script setup>
import { computed, ref } from "vue";
import Avatar from "./Avatar.vue";
import {
  apDomainChoices,
  bindHomeAp,
  importIdentity,
  needsApBinding,
  saveProfile,
  state,
} from "../store.js";
import ApPicker from "./ApPicker.vue";
import { T } from "../terms.js";

/*
 * First run has two blocking segments, in order:
 *   1. connect a server (the access point this client sends through);
 *   2. choose a nickname.
 * The server segment has no skip: without it nothing can be sent or received.
 * Under it sits the secondary door for a device that already belongs to an
 * identity: a recovery code replaces this machine's freshly made identity with
 * the imported one, and the wizard then carries on with binding and naming.
 * Neither segment uses protocol words — it is a domain, not a key or a hint.
 */

const domain = ref("");
const apBusy = ref(false);
const apError = ref("");

const name = ref("");
const busy = ref(false);
const error = ref("");

const recoveryOpen = ref(false);
const recovery = ref("");
const recoveryBusy = ref(false);
const recoveryError = ref("");
const recoveryDone = ref("");

const previewName = computed(() => name.value.trim() || T.youFallback);

async function submitAp() {
  const value = domain.value.trim();
  if (!value || apBusy.value) return;
  apBusy.value = true;
  apError.value = "";
  try {
    await bindHomeAp(value);
    // With a nickname already saved the surface drops straight into chat;
    // otherwise this form swaps to the nickname segment on its own.
  } catch (e) {
    apError.value = String(e);
  } finally {
    apBusy.value = false;
  }
}

async function submit() {
  if (!name.value.trim() || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await saveProfile(name.value, "");
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

/// Import before binding: the identity comes first, then the server, then the
/// nickname. A failure keeps the typed code so a pasted-but-mangled code can be
/// fixed in place instead of retyped.
async function submitRecovery() {
  const value = recovery.value.trim();
  if (!value || recoveryBusy.value) return;
  recoveryBusy.value = true;
  recoveryError.value = "";
  try {
    await importIdentity(value);
    recoveryDone.value = T.recoveryDone;
    recoveryOpen.value = false;
    recovery.value = "";
  } catch (e) {
    recoveryError.value = String(e?.message || e);
  } finally {
    recoveryBusy.value = false;
  }
}
</script>

<template>
  <section class="wizard" :aria-label="T.firstRunAria">
    <form v-if="needsApBinding" class="wizard-card" @submit.prevent="submitAp">
      <h1>{{ T.apTitle }}</h1>
      <p class="muted">{{ T.apIntro }}</p>

      <label class="field">
        <span>{{ T.apLabel }}</span>
        <ApPicker
          v-model="domain"
          :options="apDomainChoices"
          :placeholder="T.apPlaceholder"
          :aria-label="T.apLabel"
          :invalid="Boolean(apError)"
          :disabled="apBusy"
        />
      </label>
      <p class="muted small">{{ T.apPickHint }}</p>
      <p class="muted small">{{ T.apHelp }}</p>

      <div v-if="apError" class="note danger" role="alert">{{ apError }}</div>

      <button class="primary wide" type="submit" :disabled="!domain.trim() || apBusy">
        {{ apBusy ? T.apConnecting : T.apConnect }}
      </button>

      <div v-if="!recoveryDone" class="recovery-entry">
        <button
          type="button"
          class="ghost small"
          :aria-expanded="recoveryOpen"
          @click="recoveryOpen = !recoveryOpen"
        >
          {{ T.recoveryEntry }}
        </button>
        <div v-if="recoveryOpen" class="recovery-form">
          <label class="field">
            <span>{{ T.recoveryLabel }}</span>
            <input
              v-model="recovery"
              type="password"
              :placeholder="T.recoveryPlaceholder"
              :aria-label="T.recoveryLabel"
              autocomplete="off"
              spellcheck="false"
              :disabled="recoveryBusy"
              @keydown.enter.prevent="submitRecovery"
            />
          </label>
          <div v-if="recoveryError" class="note danger" role="alert">{{ recoveryError }}</div>
          <button
            type="button"
            class="primary"
            :disabled="!recovery.trim() || recoveryBusy"
            @click="submitRecovery"
          >
            {{ recoveryBusy ? T.recoveryConnecting : T.recoveryConnect }}
          </button>
        </div>
      </div>
    </form>

    <form v-else class="wizard-card" @submit.prevent="submit">
      <Avatar :name="previewName" :seed="state.identity?.address || 'me'" :size="88" />
      <h1>{{ T.nicknameTitle }}</h1>
      <p class="muted">{{ T.nicknameLead }}</p>

      <label class="field">
        <span>{{ T.fieldName }}</span>
        <input
          v-model="name"
          data-autofocus
          :placeholder="T.nicknamePlaceholder"
          :aria-label="T.fieldName"
          maxlength="32"
          autocomplete="nickname"
        />
      </label>

      <div class="avatar-placeholder">
        <span class="muted small">{{ T.onboardingAvatarNote }}</span>
      </div>

      <div v-if="error" class="note danger" role="alert">{{ error }}</div>

      <button class="primary wide" type="submit" :disabled="!name.trim() || busy">
        {{ busy ? T.saving : T.startUsing }}
      </button>
    </form>

    <div v-if="recoveryDone" class="note wizard-note" role="status">{{ recoveryDone }}</div>
  </section>
</template>
