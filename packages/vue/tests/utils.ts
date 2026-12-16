/* eslint-disable import/no-extraneous-dependencies */
import type {
  MonoCloudSession,
  MonoCloudTokens,
  MonoCloudWebJSClient,
  SessionChangeListener,
} from '@monocloud/auth-web-js';
import { mount, type VueWrapper } from '@vue/test-utils';
import { type Mock, vi } from 'vitest';
import { defineComponent, h, type Component, type VNode } from 'vue';
import { createMonoCloud } from '../src/create-monocloud';
import type { MonoCloudPluginOptions } from '../src/types';
import { useAuth } from '../src/use-auth';

export type MockClient = {
  [
    K in keyof Pick<
      MonoCloudWebJSClient,
      | 'processCallback'
      | 'getSession'
      | 'getTokens'
      | 'signIn'
      | 'signOut'
      | 'signInSilent'
      | 'refreshSession'
      | 'refetchUserInfo'
      | 'onSessionChange'
    >
  ]: Mock;
} & {
  oidcClient: {
    [K in keyof Pick<MonoCloudWebJSClient['oidcClient'], 'revokeToken'>]: Mock;
  };
  emit: (session?: MonoCloudSession) => void;
};

export const makeMockClient = (
  overrides: Partial<MockClient> = {}
): MockClient => {
  const listeners = new Set<SessionChangeListener>();

  const client: MockClient = {
    processCallback: vi.fn().mockResolvedValue(undefined),
    getSession: vi.fn().mockResolvedValue(undefined),
    getTokens: vi
      .fn()
      .mockResolvedValue({ isExpired: false } as MonoCloudTokens),
    signIn: vi.fn().mockResolvedValue(undefined),
    signOut: vi.fn().mockResolvedValue(undefined),
    signInSilent: vi.fn().mockResolvedValue(undefined),
    refreshSession: vi.fn().mockResolvedValue(undefined),
    refetchUserInfo: vi.fn().mockResolvedValue(undefined),
    onSessionChange: vi.fn((listener: SessionChangeListener) => {
      let notified = false;

      listeners.add(session => {
        notified = true;
        listener(session);
      });

      void client.getSession().then((session?: MonoCloudSession) => {
        if (!notified) {
          listener(session);
        }
      });
    }),
    emit: session => listeners.forEach(listener => listener(session)),
    oidcClient: { revokeToken: vi.fn().mockResolvedValue(undefined) },
    ...overrides,
  };

  return client;
};

export const setMockClient = (client: MockClient): void => {
  (globalThis as Record<string, unknown>).mcMockClient = client;
};

export const getClientOptions = (): Record<string, unknown> =>
  (globalThis as Record<string, unknown>).mcMockClientOptions as Record<
    string,
    unknown
  >;

export const aSession = (
  overrides: Partial<MonoCloudSession> = {}
): MonoCloudSession =>
  ({
    user: { sub: 'user-1', email: 'user@example.com', groups: ['admin'] },
    idToken: 'id-token',
    ...overrides,
  }) as MonoCloudSession;

export const pluginOptions = {
  tenantDomain: 'https://tenant.us.monocloud.com',
  clientId: 'client-id',
};

export const mountWithPlugin = (
  component: Component,
  options: Partial<MonoCloudPluginOptions> = {}
): VueWrapper =>
  mount(component, {
    global: {
      plugins: [createMonoCloud({ ...pluginOptions, ...options })],
    },
  });

export const AuthProbe = defineComponent({
  setup(): () => VNode {
    const { isLoading, isAuthenticated, user, error } = useAuth();

    return () =>
      h('div', [
        h('span', { 'data-testid': 'loading' }, String(isLoading.value)),
        h(
          'span',
          { 'data-testid': 'authenticated' },
          String(isAuthenticated.value)
        ),
        h('span', { 'data-testid': 'user' }, user.value?.sub ?? ''),
        h('span', { 'data-testid': 'error' }, error.value?.message ?? ''),
      ]);
  },
});

export const probeText = (wrapper: VueWrapper, testId: string): string =>
  wrapper.get(`[data-testid="${testId}"]`).text();
