/* eslint-disable import/no-extraneous-dependencies */
import type { MonoCloudWebJSClient } from '@monocloud/auth-web-js';
import { MonoCloudJsError } from '@monocloud/auth-web-js';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { defineComponent } from 'vue';
import { useClient } from '../src/use-client';
import {
  makeMockClient,
  mountWithPlugin,
  setMockClient,
  type MockClient,
} from './utils';

describe('useClient', () => {
  let client: MockClient;
  let resolved: MonoCloudWebJSClient | undefined;

  const ClientProbe = defineComponent({
    setup(): () => null {
      resolved = useClient();
      return () => null;
    },
  });

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
    resolved = undefined;
  });

  it('throws when the plugin is not installed', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    expect(() => mount(ClientProbe)).toThrow(MonoCloudJsError);
    expect(() => mount(ClientProbe)).toThrow(
      'useClient() requires the MonoCloud plugin. Install it with app.use(createMonoCloud({ ... })).'
    );

    warn.mockRestore();
  });

  it('returns the underlying client when the plugin is installed', () => {
    mountWithPlugin(ClientProbe, { autoProcessCallback: false });

    expect(resolved).toBe(client);
  });
});
