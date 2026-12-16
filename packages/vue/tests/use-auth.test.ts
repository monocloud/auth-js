/* eslint-disable import/no-extraneous-dependencies */
import { MonoCloudJsError } from '@monocloud/auth-web-js';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp, defineComponent, h, type VNode } from 'vue';
import { createMonoCloud } from '../src/create-monocloud';
import type { MonoCloudAuth } from '../src/types';
import { useAuth } from '../src/use-auth';
import {
  AuthProbe,
  aSession,
  makeMockClient,
  mountWithPlugin,
  pluginOptions,
  probeText,
  setMockClient,
  type MockClient,
} from './utils';

describe('useAuth', () => {
  let client: MockClient;

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
  });

  it('throws when the plugin is not installed', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    expect(() => mount(AuthProbe)).toThrow(MonoCloudJsError);
    expect(() => mount(AuthProbe)).toThrow(
      'useAuth() requires the MonoCloud plugin. Install it with app.use(createMonoCloud({ ... })).'
    );

    warn.mockRestore();
  });

  it('throws when called outside of setup()', () => {
    expect(() => useAuth()).toThrow(MonoCloudJsError);
    expect(() => useAuth()).toThrow(
      'useAuth() must be called inside setup() or app.runWithContext().'
    );
  });

  it('works inside app.runWithContext()', async () => {
    const app = createApp({}).use(createMonoCloud(pluginOptions));

    const { signIn } = app.runWithContext(() => useAuth());
    await signIn();

    expect(client.signIn).toHaveBeenCalledTimes(1);
  });

  it('processes the callback with the same state tracking as the plugin', async () => {
    const err = new Error('bad state');
    client.processCallback.mockRejectedValue(err);
    const app = createApp({}).use(
      createMonoCloud({ ...pluginOptions, autoProcessCallback: false })
    );
    const { processCallback, error, isLoading } = app.runWithContext(() =>
      useAuth()
    );

    await expect(processCallback()).rejects.toBe(err);

    expect(client.processCallback).toHaveBeenCalledTimes(1);
    expect(error.value).toBe(err);
    expect(isLoading.value).toBe(false);
  });

  it('returns the same state and actions to every component', async () => {
    const resolved: MonoCloudAuth[] = [];
    const Child = defineComponent({
      setup(): () => null {
        resolved.push(useAuth());
        return () => null;
      },
    });
    const Parent = defineComponent({
      setup(): () => VNode {
        resolved.push(useAuth());
        return () => h('div', [h(Child), h(Child)]);
      },
    });

    mountWithPlugin(Parent);
    await flushPromises();

    expect(resolved).toHaveLength(3);
    expect(new Set(resolved).size).toBe(1);
  });

  it('re-renders when an action changes the session', async () => {
    client.getSession.mockResolvedValue(aSession());
    const Controls = defineComponent({
      setup(): () => VNode {
        const { signOut } = useAuth();
        return () =>
          h('button', { onClick: () => signOut({ mode: 'popup' }) }, 'out');
      },
    });
    const wrapper = mountWithPlugin(
      defineComponent({
        setup(): () => VNode {
          return () => h('div', [h(AuthProbe), h(Controls)]);
        },
      })
    );
    await flushPromises();

    expect(probeText(wrapper, 'authenticated')).toBe('true');

    client.signOut.mockImplementation(() => {
      client.emit(undefined);
      return Promise.resolve();
    });
    await wrapper.get('button').trigger('click');
    await flushPromises();

    expect(client.signOut).toHaveBeenCalledWith({ mode: 'popup' });
    expect(probeText(wrapper, 'authenticated')).toBe('false');
    expect(probeText(wrapper, 'user')).toBe('');
  });
});
