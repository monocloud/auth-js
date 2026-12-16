<script setup lang="ts">
import {
  SignIn,
  SignOut,
  SignUp,
  useAuth,
  useClient,
} from '@monocloud/auth-vue';
import { RouterLink, RouterView } from 'vue-router';

const {
  isLoading,
  isAuthenticated,
  error,
  getTokens,
  refreshSession,
  refetchUserInfo,
  signInSilent,
} = useAuth();
const client = useClient();

const handleSilentSignIn = async (): Promise<void> => {
  await signInSilent().catch(() => undefined);
};

const handleGetTokens = async (): Promise<void> => {
  const tokens = await getTokens();
  console.log('tokens', tokens);
};

const handleRevoke = async (): Promise<void> => {
  const tokens = await getTokens();
  await client.oidcClient.revokeToken(tokens.accessToken);
};
</script>

<template>
  <main>
    <h1>MonoCloud Vue SDK</h1>

    <p v-if="isLoading" class="status">Loading…</p>
    <p v-else class="status">
      Authenticated: <strong>{{ isAuthenticated }}</strong>
    </p>
    <p v-if="error" class="error">Error: {{ error.message }}</p>

    <div class="actions">
      <SignIn>Sign In</SignIn>
      <SignUp>Sign Up</SignUp>
      <SignOut federated-sign-out>Sign Out (Federated)</SignOut>
      <SignOut :federated-sign-out="false" return-url="/">
        Sign Out (Local)
      </SignOut>
      <button @click="handleSilentSignIn">Silent Sign In</button>
      <button @click="refreshSession()">Refresh Session</button>
      <button @click="refetchUserInfo()">Refetch User</button>
      <button @click="handleGetTokens">Get Tokens</button>
      <button @click="handleRevoke">Revoke Access Token</button>
    </div>

    <nav>
      <RouterLink to="/">Home</RouterLink>
      <RouterLink to="/dashboard">Dashboard (signed in)</RouterLink>
      <RouterLink to="/admin">Admin (admin group)</RouterLink>
    </nav>

    <RouterView />
  </main>
</template>
