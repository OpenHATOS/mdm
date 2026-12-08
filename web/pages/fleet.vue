<script setup lang="ts">
import type { CreateRolloutRequest, UpsertGroupRequest } from '~/types/mdm'

const {
  listGroups,
  createGroup,
  listRollouts,
  createRollout,
  advanceRollout,
  listAuditEvents,
  listPacks,
} = useMdmApi()

const { data: groups, refresh: refreshGroups } = await useAsyncData('fleet-groups', listGroups)
const { data: rollouts, refresh: refreshRollouts } = await useAsyncData('fleet-rollouts', listRollouts)
const { data: auditEvents, refresh: refreshAudit } = await useAsyncData('fleet-audit', listAuditEvents)
const { data: packs } = await useAsyncData('fleet-packs', listPacks)

const groupName = ref('')
const groupPack = ref('recommended')
const groupTags = ref('workstations')
const rolloutName = ref('')
const rolloutGroupId = ref('')
const rolloutThreshold = ref(10)
const statusMessage = ref('')

async function onCreateGroup() {
  if (!groupName.value.trim()) return
  const payload: UpsertGroupRequest = {
    name: groupName.value.trim(),
    tags: groupTags.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean),
    spec: {},
    pack_id: groupPack.value || null,
    device_ids: [],
  }
  await createGroup(payload)
  groupName.value = ''
  statusMessage.value = 'Group created.'
  await Promise.all([refreshGroups(), refreshAudit()])
}

async function onCreateRollout() {
  if (!rolloutName.value.trim() || !rolloutGroupId.value) return
  const payload: CreateRolloutRequest = {
    name: rolloutName.value.trim(),
    group_id: rolloutGroupId.value,
    failure_threshold_percent: rolloutThreshold.value,
  }
  await createRollout(payload)
  rolloutName.value = ''
  statusMessage.value = 'Rollout ring started in canary stage.'
  await Promise.all([refreshRollouts(), refreshAudit()])
}

async function onAdvanceRollout(id: string) {
  await advanceRollout(id)
  statusMessage.value = 'Rollout stage evaluated.'
  await Promise.all([refreshRollouts(), refreshAudit()])
}
</script>

<template>
  <section>
    <div class="header-row">
      <h1>Fleet Operations</h1>
      <NuxtLink to="/">Back to Fleet</NuxtLink>
    </div>

    <p v-if="statusMessage" class="status-banner">{{ statusMessage }}</p>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Device Groups &amp; Check Pack Inheritance</h2>
      <form class="inline-form" @submit.prevent="onCreateGroup">
        <input v-model="groupName" placeholder="Group name (e.g. engineering)" required>
        <input v-model="groupTags" placeholder="Comma-separated tags">
        <select v-model="groupPack">
          <option v-for="p in packs || []" :key="p.id" :value="p.id">
            {{ p.name }} (v{{ p.version }})
          </option>
        </select>
        <button type="submit">Create Group</button>
      </form>
      <ul v-if="groups?.length">
        <li v-for="g in groups" :key="g.group_id">
          <strong>{{ g.name }}</strong> (priority {{ g.priority }}, pack: {{ g.pack_id || 'none' }}, members: {{ g.device_ids.length }})
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Staged Rollout Rings</h2>
      <form class="inline-form" @submit.prevent="onCreateRollout">
        <input v-model="rolloutName" placeholder="Rollout name (e.g. Recommended v3 -> v4)" required>
        <select v-model="rolloutGroupId" required>
          <option value="">Select group...</option>
          <option v-for="g in groups || []" :key="g.group_id" :value="g.group_id">
            {{ g.name }}
          </option>
        </select>
        <input v-model.number="rolloutThreshold" type="number" min="1" max="100">
        <button type="submit">Start Canary Rollout</button>
      </form>
      <ul v-if="rollouts?.length">
        <li v-for="r in rollouts" :key="r.rollout_id">
          <strong>{{ r.name }}</strong> — stage: <code>{{ r.stage }}</code>
          ({{ r.failed_count }}/{{ r.evaluated_count }} failed, threshold {{ r.failure_threshold_percent }}%)
          <button
            v-if="r.stage !== 'halted' && r.stage !== 'completed'"
            type="button"
            @click="onAdvanceRollout(r.rollout_id)"
          >
            Evaluate &amp; Advance
          </button>
        </li>
      </ul>
    </div>

    <div class="card">
      <h2>Audit Trail</h2>
      <ul v-if="auditEvents?.length">
        <li v-for="ev in auditEvents" :key="ev.event_id">
          <code>{{ ev.occurred_at }}</code> [{{ ev.category }}] <strong>{{ ev.actor }}</strong>: {{ ev.summary }}
        </li>
      </ul>
      <p v-else>No audit events recorded yet.</p>
    </div>
  </section>
</template>
