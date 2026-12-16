<script setup lang="ts">
import { Protected, useAuth } from '@monocloud/auth-vue';

const { session, user } = useAuth();
</script>

<template>
  <section>
    <h2>Session</h2>
    <pre>{{ JSON.stringify(session ?? {}, null, 2) }}</pre>
  </section>

  <Protected>
    <section>
      <h2>Protected content</h2>
      <pre>{{ JSON.stringify(user, null, 2) }}</pre>
    </section>
    <template #fallback>
      <p>Sign in to view the protected content.</p>
    </template>
  </Protected>

  <Protected :groups="['admin']">
    <section>
      <h2>Admin content</h2>
      <p>You are a member of the <code>admin</code> group.</p>
    </section>
    <template #group-access-denied="{ user: deniedUser }">
      <p>{{ deniedUser.email }} is not a member of the admin group.</p>
    </template>
  </Protected>
</template>
