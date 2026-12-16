import type { SignOutOptions } from '@monocloud/auth-web-js';
import {
  defineComponent,
  h,
  type DefineSetupFnComponent,
  type PropType,
  type VNode,
} from 'vue';
import { useAuth } from '../use-auth';

/**
 * Props for the `<SignOut />` component.
 *
 * @category Types
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface SignOutProps extends SignOutOptions {}

const signOutProps = {
  idTokenHint: String as PropType<SignOutProps['idTokenHint']>,
  postLogoutRedirectUri: String as PropType<
    SignOutProps['postLogoutRedirectUri']
  >,
  mode: String as PropType<SignOutProps['mode']>,
  federatedSignOut: {
    type: Boolean as PropType<SignOutProps['federatedSignOut']>,
    default: undefined,
  },
  returnUrl: String as PropType<SignOutProps['returnUrl']>,
} satisfies Record<keyof SignOutProps, unknown>;

/**
 * `<SignOut>` renders a button that starts the sign-out flow when clicked.
 *
 * @remarks
 * The default slot is rendered as the button content and falls back to
 * "Sign Out". Attributes such as `class` and listeners such as `@click` are
 * passed through to the `<button>` element.
 *
 * @example Basic Usage
 *
 * ```vue:src/SignOutButton.vue tab="Basic Usage" tab-group="SignOut"
 * <script setup lang="ts">
 * import { SignOut } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignOut>Sign Out</SignOut>
 * </template>
 * ```
 *
 * @example Customized
 *
 * ```vue:src/SignOutButton.vue tab="Customized" tab-group="SignOut"
 * <script setup lang="ts">
 * import { SignOut } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignOut federated-sign-out>Log out</SignOut>
 * </template>
 * ```
 *
 * @category Components
 */
export const SignOut: DefineSetupFnComponent<SignOutProps> = defineComponent(
  (props: SignOutProps, { slots }) => {
    const { signOut } = useAuth();

    return (): VNode =>
      h(
        'button',
        {
          type: 'button',
          onClick: () => {
            void signOut({ ...props });
          },
        },
        slots.default?.() ?? 'Sign Out'
      );
  },
  { name: 'MonoCloudSignOut', props: signOutProps }
);
