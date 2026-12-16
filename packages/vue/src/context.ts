import { MonoCloudJsError } from '@monocloud/auth-web-js';
import { hasInjectionContext, inject, type InjectionKey } from 'vue';
import type { MonoCloudVueClient } from './monocloud-vue-client';

export const MONOCLOUD_INJECTION_KEY: InjectionKey<MonoCloudVueClient> =
  Symbol('monocloud');

export const injectClient = (caller: string): MonoCloudVueClient => {
  if (!hasInjectionContext()) {
    throw new MonoCloudJsError(
      `${caller} must be called inside setup() or app.runWithContext().`
    );
  }

  const client = inject(MONOCLOUD_INJECTION_KEY, null);

  if (!client) {
    throw new MonoCloudJsError(
      `${caller} requires the MonoCloud plugin. Install it with app.use(createMonoCloud({ ... })).`
    );
  }

  return client;
};
