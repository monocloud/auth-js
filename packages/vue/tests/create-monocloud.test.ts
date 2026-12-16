/* eslint-disable import/no-extraneous-dependencies */
import type { PostCallback } from '@monocloud/auth-web-js';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, h, type VNode } from 'vue';
import { createRouter, createWebHistory } from 'vue-router';
import { createMonoCloud } from '../src/create-monocloud';
import { routeGuard } from '../src/route-guard';
import {
  AuthProbe,
  aSession,
  getClientOptions,
  makeMockClient,
  mountWithPlugin,
  pluginOptions,
  probeText,
  setMockClient,
  type MockClient,
} from './utils';

const OptionsProbe = defineComponent({
  render(): VNode {
    return h(
      'div',
      `${this.$monoCloud.isAuthenticated}:${this.$monoCloud.user?.sub ?? ''}`
    );
  },
});

describe('createMonoCloud', () => {
  let client: MockClient;

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('creates the client when the plugin is installed', () => {
    const plugin = createMonoCloud(pluginOptions);

    expect(getClientOptions()).toBeUndefined();

    mount(AuthProbe, { global: { plugins: [plugin] } });

    expect(getClientOptions()).toEqual({
      ...pluginOptions,
      postCallback: expect.any(Function),
    });
  });

  it('forwards the client options without autoProcessCallback', () => {
    mountWithPlugin(AuthProbe, {
      appUrl: 'https://app.example.com',
      autoProcessCallback: false,
    });

    expect(getClientOptions()).toEqual({
      ...pluginOptions,
      appUrl: 'https://app.example.com',
      postCallback: expect.any(Function),
    });
  });

  it('runs a consumer-provided postCallback after a completed callback', async () => {
    const postCallback = vi.fn();
    const state = { mode: 'redirect', returnUrl: '/dashboard' } as const;
    mountWithPlugin(AuthProbe, { postCallback });

    await (getClientOptions().postCallback as PostCallback)(state);

    expect(postCallback).toHaveBeenCalledWith(state);
  });

  it('auto-processes the callback on install and hydrates an authenticated session', async () => {
    client.getSession.mockResolvedValue(aSession());

    const wrapper = mountWithPlugin(AuthProbe);
    await flushPromises();

    expect(client.processCallback).toHaveBeenCalledTimes(1);
    expect(probeText(wrapper, 'authenticated')).toBe('true');
    expect(probeText(wrapper, 'user')).toBe('user-1');
    expect(probeText(wrapper, 'loading')).toBe('false');
  });

  it('hydrates as unauthenticated when there is no session', async () => {
    const wrapper = mountWithPlugin(AuthProbe);
    await flushPromises();

    expect(probeText(wrapper, 'loading')).toBe('false');
    expect(probeText(wrapper, 'authenticated')).toBe('false');
    expect(probeText(wrapper, 'user')).toBe('');
  });

  it('sets the error state when callback processing fails', async () => {
    client.processCallback.mockRejectedValue(new Error('bad state'));

    const wrapper = mountWithPlugin(AuthProbe);
    await flushPromises();

    expect(probeText(wrapper, 'error')).toBe('bad state');
    expect(probeText(wrapper, 'authenticated')).toBe('false');
    expect(probeText(wrapper, 'loading')).toBe('false');
  });

  it('logs the error when processing the callback fails', async () => {
    const err = new Error('bad state');
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    client.processCallback.mockRejectedValue(err);

    mountWithPlugin(AuthProbe);
    await flushPromises();

    expect(error).toHaveBeenCalledWith(err);
  });

  describe('after a failed callback', () => {
    const currentUrl = (): string =>
      `${window.location.pathname}${window.location.search}${window.location.hash}`;

    beforeEach(() => {
      window.history.replaceState(null, '', '/?code=abc&state=xyz');
      client.processCallback.mockRejectedValue(new Error('bad state'));
    });

    it('removes the callback parameters from the URL', async () => {
      mountWithPlugin(AuthProbe);
      await flushPromises();

      expect(currentUrl()).toBe('/');
    });

    it('removes the callback parameters once a route guarded by routeGuard() settles', async () => {
      const requireAuth = routeGuard();
      const router = createRouter({
        history: createWebHistory(),
        routes: [{ path: '/', component: { render: (): null => null } }],
      });
      router.beforeEach(to => requireAuth(to));

      mount(AuthProbe, {
        global: { plugins: [router, createMonoCloud(pluginOptions)] },
      });
      await flushPromises();

      expect(client.signIn).not.toHaveBeenCalled();
      expect(currentUrl()).toBe('/');
    });

    it('leaves the URL to a consumer-provided postCallback', async () => {
      mountWithPlugin(AuthProbe, { postCallback: vi.fn() });
      await flushPromises();

      expect(currentUrl()).toBe('/?code=abc&state=xyz');
    });
  });

  it('skips processCallback but still hydrates when autoProcessCallback is false', async () => {
    client.getSession.mockResolvedValue(aSession());

    const wrapper = mountWithPlugin(AuthProbe, { autoProcessCallback: false });
    await flushPromises();

    expect(client.processCallback).not.toHaveBeenCalled();
    expect(probeText(wrapper, 'authenticated')).toBe('true');
    expect(probeText(wrapper, 'loading')).toBe('false');
  });

  it('exposes the unwrapped state as $monoCloud for the Options API', async () => {
    client.getSession.mockResolvedValue(aSession());

    const wrapper = mountWithPlugin(OptionsProbe);
    await flushPromises();

    expect(wrapper.text()).toBe('true:user-1');
  });

  it('exposes the actions on $monoCloud', async () => {
    const wrapper = mountWithPlugin(OptionsProbe);
    await flushPromises();

    await wrapper.vm.$monoCloud.signIn({ mode: 'popup' });

    expect(client.signIn).toHaveBeenCalledWith({ mode: 'popup' });
  });

  it('makes $monoCloud read-only', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const wrapper = mountWithPlugin(OptionsProbe);
    await flushPromises();

    (wrapper.vm.$monoCloud as { isLoading: boolean }).isLoading = true;

    expect(wrapper.vm.$monoCloud.isLoading).toBe(false);
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('target is readonly'),
      expect.anything()
    );
    warn.mockRestore();
  });
});
