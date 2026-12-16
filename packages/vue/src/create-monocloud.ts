import { readonly, type App } from 'vue';
import type { Router } from 'vue-router';
import { MONOCLOUD_INJECTION_KEY } from './context';
import { MonoCloudVueClient } from './monocloud-vue-client';
import {
  captureFirstNavigation,
  createPostCallback,
  removeCallbackParams,
} from './post-callback';
import type { MonoCloudPlugin, MonoCloudPluginOptions } from './types';
import type { useAuth } from './use-auth';
import type { useClient } from './use-client';

/**
 * `createMonoCloud()` creates the MonoCloud Vue plugin. Installing it with
 * `app.use()` initializes the MonoCloud JavaScript client and makes the
 * authentication state and actions available through {@link useAuth}.
 *
 * @remarks
 * The plugin creates one client per application. When installed, it:
 *
 * - provides the client to {@link useAuth} and {@link useClient},
 * - registers a read-only `$monoCloud` global property for the Options API and templates, and
 * - processes a pending sign-in or sign-out callback, unless {@link MonoCloudPluginOptions.autoProcessCallback | autoProcessCallback} is `false`.
 *
 * Unless you pass your own `postCallback`, a completed callback navigates to
 * its `returnUrl` with vue-router, so the application is not reloaded. Without
 * vue-router, the browser loads the `returnUrl` instead.
 *
 * @example Basic setup
 *
 * ```ts:src/main.ts tab="Basic setup" tab-group="createMonoCloud"
 * import { createApp } from "vue";
 * import { createMonoCloud } from "@monocloud/auth-vue";
 * import App from "./App.vue";
 *
 * createApp(App)
 *   .use(
 *     createMonoCloud({
 *       tenantDomain: "https://your-tenant-domain",
 *       clientId: "your-client-id",
 *     })
 *   )
 *   .mount("#app");
 * ```
 *
 * @example Dedicated callback route
 *
 * ```ts:src/main.ts tab="Dedicated callback route" tab-group="createMonoCloud"
 * import { createApp } from "vue";
 * import { createMonoCloud } from "@monocloud/auth-vue";
 * import App from "./App.vue";
 * import { router } from "./router";
 *
 * createApp(App)
 *   .use(router)
 *   .use(
 *     createMonoCloud({
 *       tenantDomain: "https://your-tenant-domain",
 *       clientId: "your-client-id",
 *       callbackPath: "/callback",
 *       signOutPath: "/callback",
 *       autoProcessCallback: false,
 *     })
 *   )
 *   .mount("#app");
 * ```
 *
 * @param options - Options for the plugin and the underlying client.
 * @returns The Vue plugin to install with `app.use()`.
 *
 * @category Functions
 */
export const createMonoCloud = (
  options: MonoCloudPluginOptions
): MonoCloudPlugin => ({
  install: (app: App): void => {
    const { autoProcessCallback = true, ...clientOptions } = options;
    const firstNavigation = captureFirstNavigation(app);
    const removeFailedCallbackParams = async (): Promise<void> => {
      if (!clientOptions.postCallback) {
        await removeCallbackParams(
          app.config.globalProperties.$router as Router | undefined,
          firstNavigation
        );
      }
    };

    const client = new MonoCloudVueClient(
      {
        ...clientOptions,
        postCallback:
          clientOptions.postCallback ??
          createPostCallback(app, clientOptions, firstNavigation),
      },
      removeFailedCallbackParams,
      app
    );
    const { globalProperties } = app.config;

    app.provide(MONOCLOUD_INJECTION_KEY, client);
    globalProperties.$monoCloud = readonly(client.auth);

    if (autoProcessCallback) {
      client.processCallback().catch((error: unknown) => {
        // eslint-disable-next-line no-console
        console.error(error);
      });
    }
  },
});
