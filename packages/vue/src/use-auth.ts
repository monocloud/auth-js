import { injectClient } from './context';
import type { createMonoCloud } from './create-monocloud';
import type { MonoCloudAuth } from './types';

/**
 * `useAuth()` is a composable that exposes the current authentication state
 * and actions provided by the plugin from {@link createMonoCloud}.
 *
 * @remarks
 * Each state field is a read-only `ref`, so the result can be destructured
 * without losing reactivity. Refs are unwrapped automatically in templates.
 *
 * @example Reading the authentication state
 *
 * ```vue:src/Profile.vue tab="Reading the authentication state" tab-group="useAuth"
 * <script setup lang="ts">
 * import { useAuth } from "@monocloud/auth-vue";
 *
 * const { isLoading, isAuthenticated, user } = useAuth();
 * </script>
 *
 * <template>
 *   <p v-if="isLoading">Loading...</p>
 *   <p v-else-if="!isAuthenticated">Not signed in</p>
 *   <p v-else>User Id: {{ user?.sub }}</p>
 * </template>
 * ```
 *
 * @example Triggering actions
 *
 * ```vue:src/Account.vue tab="Triggering actions" tab-group="useAuth"
 * <script setup lang="ts">
 * import { useAuth } from "@monocloud/auth-vue";
 *
 * const { signOut, refetchUserInfo } = useAuth();
 * </script>
 *
 * <template>
 *   <button @click="refetchUserInfo()">Refresh profile</button>
 *   <button @click="signOut()">Sign out</button>
 * </template>
 * ```
 *
 * @returns The current {@link MonoCloudAuth}.
 *
 * @category Composables
 */
export const useAuth = (): MonoCloudAuth => injectClient('useAuth()').auth;
