import type { MonoCloudUser } from '@monocloud/auth-web-js';
import { isUserInGroup } from '@monocloud/auth-web-js/utils';
import {
  defineComponent,
  type DefineSetupFnComponent,
  type PropType,
  type SlotsType,
  type VNodeChild,
} from 'vue';
import { useAuth } from '../use-auth';

/**
 * Props for the `<Protected />` component.
 *
 * @category Types
 */
export interface ProtectedComponentProps {
  /**
   * Groups required to view the protected content. By default, the user must belong to **any** of the specified groups.
   */
  groups?: string[];

  /**
   * Name of the claim that contains groups in the user profile.
   *
   * @defaultValue 'groups'
   */
  groupsClaim?: string;

  /**
   * If `true`, the user must belong to **all** specified `groups` (instead of any).
   *
   * @defaultValue false
   */
  matchAllGroups?: boolean;
}

/**
 * Slots for the `<Protected />` component.
 *
 * @category Types
 */
export interface ProtectedSlots {
  /**
   * Content to render when access is allowed.
   */
  default?: () => VNodeChild;

  /**
   * Content to render when the user is not authenticated.
   */
  fallback?: () => VNodeChild;

  /**
   * Content to render when the user is authenticated but does not meet the `groups` requirement. Receives the authenticated `user`.
   */
  'group-access-denied'?: (props: { user: MonoCloudUser }) => VNodeChild;
}

const protectedProps = {
  groups: Array as PropType<ProtectedComponentProps['groups']>,
  groupsClaim: String as PropType<ProtectedComponentProps['groupsClaim']>,
  matchAllGroups: {
    type: Boolean as PropType<ProtectedComponentProps['matchAllGroups']>,
    default: false,
  },
} satisfies Record<keyof ProtectedComponentProps, unknown>;

/**
 * `<Protected>` conditionally renders its content based on the user’s authentication state and (optionally) group membership.
 *
 * > `<Protected>` runs on the client and only affects what is rendered. It does **not** prevent data from being sent to the browser. Always enforce authorization on your APIs as well.
 *
 * @remarks
 * Nothing is rendered while the authentication state is loading. Unauthenticated
 * users see the `fallback` slot, and authenticated users who fail the `groups`
 * check see the `group-access-denied` slot.
 *
 * @example Basic Usage
 *
 * ```vue:src/Home.vue tab="Basic Usage" tab-group="Protected"
 * <script setup lang="ts">
 * import { Protected } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <Protected>
 *     This is the protected content.
 *     <template #fallback>Sign in to view the message.</template>
 *   </Protected>
 * </template>
 * ```
 *
 * @example With Groups
 *
 * ```vue:src/Home.vue tab="With Groups" tab-group="Protected"
 * <script setup lang="ts">
 * import { Protected } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <Protected :groups="['admin']">
 *     Signed in as admin
 *     <template #group-access-denied="{ user }">
 *       User {{ user.email }} is not allowed to access admin content.
 *     </template>
 *   </Protected>
 * </template>
 * ```
 *
 * @example Requiring all groups
 *
 * ```vue:src/Home.vue tab="Requiring all groups" tab-group="Protected"
 * <script setup lang="ts">
 * import { Protected } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <Protected :groups="['admin', 'billing']" match-all-groups>
 *     Sensitive settings
 *     <template #group-access-denied="{ user }">
 *       User {{ user.email }} is not allowed to access billing content.
 *     </template>
 *   </Protected>
 * </template>
 * ```
 *
 * @category Components
 */
export const Protected: DefineSetupFnComponent<
  ProtectedComponentProps,
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  {},
  SlotsType<ProtectedSlots>
> = defineComponent(
  (props: ProtectedComponentProps, { slots }) => {
    const { isLoading, isAuthenticated, user } = useAuth();

    return (): VNodeChild => {
      if (isLoading.value) {
        return null;
      }

      if (!isAuthenticated.value || !user.value) {
        return slots.fallback?.();
      }

      if (
        !props.groups ||
        isUserInGroup(
          user.value,
          props.groups,
          props.groupsClaim,
          props.matchAllGroups
        )
      ) {
        return slots.default?.();
      }

      return slots['group-access-denied']?.({ user: user.value });
    };
  },
  {
    name: 'MonoCloudProtected',
    props: protectedProps,
    slots: Object as SlotsType<ProtectedSlots>,
  }
);
