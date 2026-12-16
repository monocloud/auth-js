import type { SignInOptions } from '@monocloud/auth-web-js';
import {
  defineComponent,
  h,
  type DefineSetupFnComponent,
  type PropType,
  type VNode,
} from 'vue';
import { useAuth } from '../use-auth';

/**
 * Props for the `<SignIn />` component.
 *
 * @category Types
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface SignInProps extends Omit<SignInOptions, 'signUp'> {}

const signInProps = {
  authenticatorHint: String as PropType<SignInProps['authenticatorHint']>,
  maxAge: Number as PropType<SignInProps['maxAge']>,
  loginHint: String as PropType<SignInProps['loginHint']>,
  uiLocales: String as PropType<SignInProps['uiLocales']>,
  prompt: String as PropType<SignInProps['prompt']>,
  acrValues: Array as PropType<SignInProps['acrValues']>,
  display: String as PropType<SignInProps['display']>,
  mode: String as PropType<SignInProps['mode']>,
  returnUrl: String as PropType<SignInProps['returnUrl']>,
  scopes: String as PropType<SignInProps['scopes']>,
  resource: String as PropType<SignInProps['resource']>,
  audience: String as PropType<SignInProps['audience']>,
  idTokenHint: String as PropType<SignInProps['idTokenHint']>,
  appState: Object as PropType<SignInProps['appState']>,
} satisfies Record<keyof SignInProps, unknown>;

/**
 * `<SignIn>` renders a button that starts the sign-in flow when clicked.
 *
 * @remarks
 * The default slot is rendered as the button content and falls back to
 * "Sign In". Attributes such as `class` and listeners such as `@click` are
 * passed through to the `<button>` element.
 *
 * @example Basic Usage
 *
 * ```vue:src/SignInButton.vue tab="Basic Usage" tab-group="SignIn"
 * <script setup lang="ts">
 * import { SignIn } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignIn>Sign In</SignIn>
 * </template>
 * ```
 *
 * @example Customized
 *
 * ```vue:src/SignInButton.vue tab="Customized" tab-group="SignIn"
 * <script setup lang="ts">
 * import { SignIn } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignIn authenticator-hint="google">Sign in with Google</SignIn>
 * </template>
 * ```
 *
 * @category Components
 */
export const SignIn: DefineSetupFnComponent<SignInProps> = defineComponent(
  (props: SignInProps, { slots }) => {
    const { signIn } = useAuth();

    return (): VNode =>
      h(
        'button',
        {
          type: 'button',
          onClick: () => {
            void signIn({ ...props });
          },
        },
        slots.default?.() ?? 'Sign In'
      );
  },
  { name: 'MonoCloudSignIn', props: signInProps }
);
