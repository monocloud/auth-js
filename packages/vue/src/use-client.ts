import type { MonoCloudWebJSClient } from '@monocloud/auth-web-js';
import { injectClient } from './context';
import type { createMonoCloud } from './create-monocloud';
import type { useAuth } from './use-auth';

/**
 * `useClient()` returns the underlying {@link MonoCloudWebJSClient} created by
 * the plugin from {@link createMonoCloud}.
 *
 * @remarks
 * This is intended for advanced, lower-level operations that
 * {@link useAuth} does not cover - for example token revocation via
 * `client.oidcClient`. Most applications only need {@link useAuth}.
 *
 * Process callbacks with `useAuth().processCallback()` or
 * `<ProcessCallback />`, not `client.processCallback()`, which skips the Vue
 * error tracking.
 *
 * @example Revoking the access token
 *
 * ```vue title="Revoking the access token"
 * <script setup lang="ts">
 * import { useAuth, useClient } from "@monocloud/auth-vue";
 *
 * const { getTokens } = useAuth();
 * const client = useClient();
 *
 * const revoke = async () => {
 *   const tokens = await getTokens();
 *   await client.oidcClient.revokeToken(tokens.accessToken);
 * };
 * </script>
 *
 * <template>
 *   <button @click="revoke()">Revoke</button>
 * </template>
 * ```
 *
 * @returns The underlying {@link MonoCloudWebJSClient} instance.
 *
 * @category Composables
 */
export const useClient = (): MonoCloudWebJSClient =>
  injectClient('useClient()').client;
