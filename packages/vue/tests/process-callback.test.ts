/* eslint-disable import/no-extraneous-dependencies */
import { MonoCloudJsError } from '@monocloud/auth-web-js';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, h, type VNode } from 'vue';
import { ProcessCallback } from '../src/components/process-callback';
import { useAuth } from '../src/use-auth';
import {
  AuthProbe,
  aSession,
  makeMockClient,
  mountWithPlugin,
  probeText,
  setMockClient,
  type MockClient,
} from './utils';

const renderCallback = (
  slots: Record<string, (props: { error: Error }) => string> = {}
): VueWrapper =>
  mountWithPlugin(
    defineComponent({
      setup(): () => VNode {
        return () => h('div', [h(ProcessCallback, null, slots), h(AuthProbe)]);
      },
    }),
    { autoProcessCallback: false }
  );

describe('ProcessCallback', () => {
  let client: MockClient;

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
  });

  it('throws when rendered without the plugin', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    expect(() => mount(ProcessCallback)).toThrow(MonoCloudJsError);
    expect(() => mount(ProcessCallback)).toThrow(
      '<ProcessCallback /> requires the MonoCloud plugin. Install it with app.use(createMonoCloud({ ... })).'
    );

    warn.mockRestore();
  });

  it('renders the loading slot while the callback is being processed', async () => {
    client.processCallback.mockReturnValue(new Promise(() => {}));

    const wrapper = renderCallback({
      loading: () => 'loading',
      default: () => 'done',
    });
    await flushPromises();

    expect(wrapper.text()).toContain('loading');
    expect(wrapper.text()).not.toContain('done');
  });

  it('processes the callback once and renders the default slot on success', async () => {
    client.getSession.mockResolvedValue(aSession());

    const wrapper = renderCallback({
      loading: () => 'loading',
      default: () => 'done',
    });
    await flushPromises();

    expect(client.processCallback).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toContain('done');
    expect(probeText(wrapper, 'authenticated')).toBe('true');
  });

  it('renders the error slot with the error on failure', async () => {
    client.processCallback.mockRejectedValue(new Error('boom'));

    const wrapper = renderCallback({
      loading: () => 'loading',
      error: ({ error }) => `error:${error.message}`,
    });
    await flushPromises();

    expect(wrapper.text()).toContain('error:boom');
    expect(probeText(wrapper, 'error')).toBe('boom');
  });

  it('keeps loading while the callback is being exchanged', async () => {
    let finish: () => void = () => {};
    client.processCallback.mockReturnValue(
      new Promise<void>(resolve => {
        finish = resolve;
      })
    );

    const wrapper = renderCallback();
    await flushPromises();

    expect(probeText(wrapper, 'loading')).toBe('true');

    client.emit(aSession());
    finish();
    await flushPromises();

    expect(probeText(wrapper, 'loading')).toBe('false');
    expect(probeText(wrapper, 'authenticated')).toBe('true');
  });

  it('mounts once inside a layout that hides it while loading', async () => {
    client.processCallback
      .mockResolvedValueOnce(undefined)
      .mockReturnValue(new Promise(() => {}));

    const wrapper = mountWithPlugin(
      defineComponent({
        setup(): () => VNode | null {
          const { isLoading } = useAuth();

          return () => {
            if (isLoading.value) {
              return null;
            }

            return h(ProcessCallback, null, { default: () => 'done' });
          };
        },
      }),
      { autoProcessCallback: false }
    );
    await flushPromises();

    expect(client.processCallback).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toBe('done');
  });

  it('renders nothing on failure when no error slot is provided', async () => {
    client.processCallback.mockRejectedValue(new Error('boom'));

    const wrapper = mountWithPlugin(ProcessCallback, {
      autoProcessCallback: false,
    });
    await flushPromises();

    expect(client.processCallback).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toBe('');
  });
});
