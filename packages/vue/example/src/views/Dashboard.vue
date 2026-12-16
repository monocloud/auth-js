<script setup lang="ts">
import { useAuth } from '@monocloud/auth-vue';

const { user } = useAuth();
</script>

<template>
  <section>
    <h2>Dashboard</h2>
    <p>
      This route is guarded by <code>routeGuard()</code>. Signed in as
      {{ user?.email ?? user?.sub }}.
    </p>
  </section>
</template>
