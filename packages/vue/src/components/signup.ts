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
 * Props for the `<SignUp />` component.
 *
 * @category Types
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface SignUpProps extends Omit<
  SignInOptions,
  'signUp' | 'authenticatorHint' | 'loginHint' | 'prompt'
> {}

const signUpProps = {
  maxAge: Number as PropType<SignUpProps['maxAge']>,
  uiLocales: String as PropType<SignUpProps['uiLocales']>,
  acrValues: Array as PropType<SignUpProps['acrValues']>,
  display: String as PropType<SignUpProps['display']>,
  mode: String as PropType<SignUpProps['mode']>,
  returnUrl: String as PropType<SignUpProps['returnUrl']>,
  scopes: String as PropType<SignUpProps['scopes']>,
  resource: String as PropType<SignUpProps['resource']>,
  audience: String as PropType<SignUpProps['audience']>,
  idTokenHint: String as PropType<SignUpProps['idTokenHint']>,
  appState: Object as PropType<SignUpProps['appState']>,
} satisfies Record<keyof SignUpProps, unknown>;

/**
 * `<SignUp>` renders a button that starts the sign-up (registration) flow when
 * clicked.
 *
 * @remarks
 * The default slot is rendered as the button content and falls back to
 * "Sign Up". Attributes such as `class` and listeners such as `@click` are
 * passed through to the `<button>` element.
 *
 * @example Basic Usage
 *
 * ```vue:src/SignUpButton.vue tab="Basic Usage" tab-group="SignUp"
 * <script setup lang="ts">
 * import { SignUp } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignUp>Create account</SignUp>
 * </template>
 * ```
 *
 * @example Customized
 *
 * ```vue:src/SignUpButton.vue tab="Customized" tab-group="SignUp"
 * <script setup lang="ts">
 * import { SignUp } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <SignUp return-url="/welcome">Sign-up now</SignUp>
 * </template>
 * ```
 *
 * @category Components
 */
export const SignUp: DefineSetupFnComponent<SignUpProps> = defineComponent(
  (props: SignUpProps, { slots }) => {
    const { signIn } = useAuth();

    return (): VNode =>
      h(
        'button',
        {
          type: 'button',
          onClick: () => {
            void signIn({ ...props, signUp: true });
          },
        },
        slots.default?.() ?? 'Sign Up'
      );
  },
  { name: 'MonoCloudSignUp', props: signUpProps }
);
