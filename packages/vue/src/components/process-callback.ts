import {
  defineComponent,
  onMounted,
  shallowRef,
  type DefineSetupFnComponent,
  type SlotsType,
  type VNodeChild,
} from 'vue';
import { injectClient } from '../context';
import type { MonoCloudPluginOptions } from '../types';

/**
 * Slots for the `<ProcessCallback />` component.
 *
 * @category Types
 */
export interface ProcessCallbackSlots {
  /**
   * Content rendered while the callback is being processed.
   */
  loading?: () => VNodeChild;

  /**
   * Content rendered when callback processing fails. Receives the `error`.
   */
  error?: (props: { error: Error }) => VNodeChild;

  /**
   * Content rendered after the callback has been processed successfully.
   */
  default?: () => VNodeChild;
}

type State =
  | { status: 'processing' }
  | { status: 'done' }
  | { status: 'error'; error: Error };

/**
 * `<ProcessCallback/>` completes a pending sign-in or sign-out callback on the
 * current URL and synchronizes the authentication state.
 *
 * @remarks
 * Render it on the dedicated route that MonoCloud redirects back to (for
 * example, `/callback`), with
 * {@link MonoCloudPluginOptions.autoProcessCallback | autoProcessCallback} set
 * to `false`. It renders no UI of its own beyond the optional `loading`,
 * `error`, and default slots. Navigation after a successful callback is
 * controlled by the plugin-level `postCallback` option, not by this component.
 *
 * @example Dedicated callback route
 *
 * ```vue title="Dedicated callback route"
 * <script setup lang="ts">
 * import { ProcessCallback } from "@monocloud/auth-vue";
 * </script>
 *
 * <template>
 *   <ProcessCallback>
 *     <template #loading>Completing sign in…</template>
 *     <template #error="{ error }">Sign in failed: {{ error.message }}</template>
 *   </ProcessCallback>
 * </template>
 * ```
 *
 * @category Components
 */
export const ProcessCallback: DefineSetupFnComponent<
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  {},
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  {},
  SlotsType<ProcessCallbackSlots>
> = defineComponent(
  (_props, { slots }) => {
    const client = injectClient('<ProcessCallback />');
    const state = shallowRef<State>({ status: 'processing' });

    onMounted(() => {
      client
        .processCallback()
        .then(() => {
          state.value = { status: 'done' };
        })
        .catch((e: Error) => {
          state.value = { status: 'error', error: e };
        });
    });

    return (): VNodeChild => {
      if (state.value.status === 'processing') {
        return slots.loading?.();
      }

      if (state.value.status === 'error') {
        return slots.error?.({ error: state.value.error });
      }

      return slots.default?.();
    };
  },
  {
    name: 'MonoCloudProcessCallback',
    slots: Object as SlotsType<ProcessCallbackSlots>,
  }
);
