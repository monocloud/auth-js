/* eslint-disable import/no-extraneous-dependencies */
import {
  MonoCloudJsError,
  type MonoCloudSession,
  type PostCallback,
} from '@monocloud/auth-web-js';
import { flushPromises } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp, defineComponent, h, type App, type Component } from 'vue';
import {
  createMemoryHistory,
  createRouter,
  RouterView,
  type Router,
  type RouteRecordRaw,
} from 'vue-router';
import { createMonoCloud } from '../src/create-monocloud';
import { routeGuard } from '../src/route-guard';
import type { MonoCloudPluginOptions, RouteGuardOptions } from '../src/types';
import { useAuth } from '../src/use-auth';
import {
  aSession,
  getClientOptions,
  makeMockClient,
  pluginOptions,
  setMockClient,
  type MockClient,
} from './utils';

const location = (fullPath: string): { path: string; fullPath: string } => ({
  path: fullPath.split('?')[0],
  fullPath,
});

const page = (name: string): Component =>
  defineComponent({ name, render: () => h('div', name) });

describe('routeGuard', () => {
  let client: MockClient;
  let mounted: App[];

  const installPlugin = async (
    session: MonoCloudSession | null = aSession()
  ): Promise<App> => {
    client.getSession.mockResolvedValue(session ?? undefined);
    const app = createApp({ render: () => null });
    app.use(createMonoCloud(pluginOptions));
    await flushPromises();
    return app;
  };

  const runGuard = (
    app: App,
    options?: RouteGuardOptions,
    fullPath = '/dashboard'
  ): Promise<boolean | string> =>
    app.runWithContext(() => routeGuard(options)(location(fullPath)));

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
    mounted = [];
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    mounted.forEach(app => app.unmount());
    vi.restoreAllMocks();
  });

  describe('outside a router', () => {
    it('throws when called outside of a navigation guard', async () => {
      const guarding = routeGuard()(location('/dashboard'));

      await expect(guarding).rejects.toBeInstanceOf(MonoCloudJsError);
      await expect(guarding).rejects.toThrow(
        'The guard returned by routeGuard() must be called synchronously inside a vue-router navigation guard, before any await.'
      );
    });

    it('throws when the application has not installed the plugin', async () => {
      await expect(runGuard(createApp({}))).rejects.toThrow(
        'routeGuard() requires the MonoCloud plugin. Install it with app.use(createMonoCloud({ ... })).'
      );
    });

    it('allows an authenticated user', async () => {
      const app = await installPlugin();

      await expect(runGuard(app)).resolves.toBe(true);
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('waits for the authentication state to load before deciding', async () => {
      let finish: () => void = () => {};
      client.processCallback.mockReturnValue(
        new Promise<void>(resolve => {
          finish = resolve;
        })
      );
      const app = await installPlugin();
      let settled = false;

      const result = runGuard(app).then(value => {
        settled = true;
        return value;
      });
      await flushPromises();

      expect(settled).toBe(false);

      finish();

      await expect(result).resolves.toBe(true);
    });

    it('allows an authenticated user while a popup sign-in is open', async () => {
      client.signIn.mockReturnValue(new Promise<void>(() => {}));
      const app = await installPlugin();
      void app.runWithContext(() => useAuth()).signIn({ mode: 'popup' });

      await expect(runGuard(app)).resolves.toBe(true);
    });

    it('starts a sign-in without waiting for an open popup sign-in', async () => {
      client.signIn.mockReturnValueOnce(new Promise<void>(() => {}));
      const app = await installPlugin(null);
      void app.runWithContext(() => useAuth()).signIn({ mode: 'popup' });

      await expect(runGuard(app)).resolves.toBe(false);
      expect(client.signIn).toHaveBeenLastCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('allows a user in any of the required groups', async () => {
      const app = await installPlugin();

      await expect(
        runGuard(app, { groups: ['admin', 'billing'] })
      ).resolves.toBe(true);
    });

    it('navigates to onAccessDenied when the user is not in the required groups', async () => {
      const app = await installPlugin();

      await expect(
        runGuard(app, { groups: ['superadmin'], onAccessDenied: '/denied' })
      ).resolves.toBe('/denied');
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('cancels the navigation when the user is not in the required groups and onAccessDenied is not set', async () => {
      const app = await installPlugin();

      await expect(runGuard(app, { groups: ['superadmin'] })).resolves.toBe(
        false
      );
    });

    it('requires all groups when matchAll is set', async () => {
      const app = await installPlugin();

      await expect(
        runGuard(app, {
          groups: ['admin', 'billing'],
          matchAll: true,
          onAccessDenied: '/denied',
        })
      ).resolves.toBe('/denied');
    });

    it('supports a custom groups claim', async () => {
      const app = await installPlugin(
        aSession({ user: { sub: 'user-1', roles: ['editor'] } })
      );

      await expect(
        runGuard(app, { groups: ['editor'], groupsClaim: 'roles' })
      ).resolves.toBe(true);
    });

    it('starts a redirect sign-in back to the requested route and cancels the navigation', async () => {
      const app = await installPlugin(null);

      await expect(runGuard(app, undefined, '/dashboard?tab=1')).resolves.toBe(
        false
      );
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard?tab=1',
      });
    });

    it('forwards the sign-in options without the group options', async () => {
      const app = await installPlugin(null);

      await runGuard(app, {
        groups: ['admin'],
        groupsClaim: 'roles',
        matchAll: true,
        onAccessDenied: '/denied',
        loginHint: 'user@example.com',
        signUp: true,
      });

      expect(client.signIn).toHaveBeenCalledWith({
        loginHint: 'user@example.com',
        signUp: true,
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it("keeps the route's own query parameters in the returnUrl outside a callback", async () => {
      const app = await installPlugin(null);

      await runGuard(app, undefined, '/orders?state=shipped&tab=1');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/orders?state=shipped&tab=1',
      });
    });

    it('lets an authenticated user through even when the callback failed', async () => {
      client.processCallback.mockRejectedValue(new Error('bad state'));
      const app = await installPlugin();

      await expect(runGuard(app)).resolves.toBe(true);
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('navigates to onAccessDenied instead of starting another sign-in when the callback has failed', async () => {
      client.processCallback.mockRejectedValue(new Error('bad state'));
      const app = await installPlugin(null);

      await expect(runGuard(app, { onAccessDenied: '/denied' })).resolves.toBe(
        '/denied'
      );
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('cancels instead of redirecting a failed callback route to itself', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const app = await installPlugin(null);

      await expect(
        runGuard(
          app,
          { onAccessDenied: '/' },
          '/?error=access_denied&state=xyz'
        )
      ).resolves.toBe(false);
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('cancels instead of redirecting a user outside the required groups to the same route', async () => {
      const app = await installPlugin();

      await expect(
        runGuard(
          app,
          { groups: ['superadmin'], onAccessDenied: '/admin' },
          '/admin'
        )
      ).resolves.toBe(false);
    });

    it('exposes the error instead of signing in again when the callback fails while the guard waits', async () => {
      let fail: (error: Error) => void = () => {};
      client.processCallback.mockReturnValue(
        new Promise<void>((_resolve, reject) => {
          fail = reject;
        })
      );
      const app = await installPlugin(null);
      const result = runGuard(app);
      await flushPromises();

      fail(new Error('access_denied'));

      await expect(result).resolves.toBe(false);
      expect(client.signIn).not.toHaveBeenCalled();
      expect(app.runWithContext(() => useAuth()).error.value?.message).toBe(
        'access_denied'
      );
    });

    it('starts a sign-in again once the session changes after a failed callback', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const app = await installPlugin(null);
      client.emit(undefined);

      await expect(runGuard(app)).resolves.toBe(false);
      expect(client.signIn).toHaveBeenCalledTimes(1);
    });

    it('treats a session without a user as unauthenticated', async () => {
      const app = await installPlugin(aSession({ user: undefined }));

      await expect(runGuard(app)).resolves.toBe(false);
      expect(client.signIn).toHaveBeenCalledTimes(1);
    });

    it('navigates to onAccessDenied and exposes the error when the sign-in cannot be started', async () => {
      const err = new Error('network down');
      client.signIn.mockRejectedValue(err);
      const app = await installPlugin(null);

      await expect(runGuard(app, { onAccessDenied: '/denied' })).resolves.toBe(
        '/denied'
      );
      expect(app.runWithContext(() => useAuth()).error.value).toBe(err);
    });

    it('cancels the navigation when the sign-in cannot be started and onAccessDenied is not set', async () => {
      client.signIn.mockRejectedValue(new Error('network down'));
      const app = await installPlugin(null);

      await expect(runGuard(app)).resolves.toBe(false);
    });

    it('still starts a sign-in after an earlier sign-in failed', async () => {
      client.signIn.mockRejectedValueOnce(new Error('Window closed by user'));
      const app = await installPlugin(null);
      await app.runWithContext(() => useAuth()).signIn({ mode: 'popup' });

      await expect(runGuard(app, { onAccessDenied: '/denied' })).resolves.toBe(
        false
      );
      expect(client.signIn).toHaveBeenLastCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('tries the sign-in again on a later navigation after it could not be started', async () => {
      client.signIn.mockRejectedValueOnce(new Error('network down'));
      const app = await installPlugin(null);
      await expect(runGuard(app, { onAccessDenied: '/denied' })).resolves.toBe(
        '/denied'
      );

      await expect(runGuard(app, { onAccessDenied: '/denied' })).resolves.toBe(
        false
      );
      expect(client.signIn).toHaveBeenCalledTimes(2);
    });
  });

  describe('with vue-router', () => {
    const mountApp = async (
      session: MonoCloudSession | undefined,
      order: 'plugin-first' | 'router-first' = 'plugin-first',
      pluginOverrides: (
        router: Router
      ) => Partial<MonoCloudPluginOptions> = () => ({})
    ): Promise<Router> => {
      client.getSession.mockResolvedValue(session);
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/', component: page('home') },
          {
            path: '/dashboard',
            component: page('dashboard'),
            beforeEnter: routeGuard(),
          },
          {
            path: '/admin',
            component: page('admin'),
            beforeEnter: routeGuard({
              groups: ['superadmin'],
              onAccessDenied: '/',
            }),
          },
          {
            path: '/billing',
            component: page('billing'),
            meta: { requiresAuth: true },
          },
        ],
      });
      const requireAuth = routeGuard();
      router.beforeEach(to => (to.meta.requiresAuth ? requireAuth(to) : true));

      const app = createApp({ render: () => h(RouterView) });
      const plugin = createMonoCloud({
        ...pluginOptions,
        ...pluginOverrides(router),
      });
      if (order === 'plugin-first') {
        app.use(plugin).use(router);
      } else {
        app.use(router).use(plugin);
      }
      app.mount(document.createElement('div'));
      mounted.push(app);
      await router.isReady();
      await flushPromises();
      return router;
    };

    const mountRoutes = (
      routes: RouteRecordRaw[],
      start?: string
    ): { app: App; router: Router } => {
      const history = createMemoryHistory();
      if (start) {
        history.replace(start);
      }
      const router = createRouter({ history, routes });
      const app = createApp({ render: () => h(RouterView) });
      app.use(createMonoCloud(pluginOptions));
      mounted.push(app);
      return { app, router };
    };

    it('lets an authenticated user through a beforeEnter guard', async () => {
      const router = await mountApp(aSession());

      await router.push('/dashboard');

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });

    it('starts a sign-in and keeps an unauthenticated user on the current route', async () => {
      const router = await mountApp(undefined);

      await router.push('/dashboard');

      expect(router.currentRoute.value.fullPath).toBe('/');
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('navigates to onAccessDenied when the group requirement is not met', async () => {
      const router = await mountApp(aSession());
      await router.push('/dashboard');

      await router.push('/admin');

      expect(router.currentRoute.value.fullPath).toBe('/');
    });

    it('works when called from a global beforeEach guard', async () => {
      const router = await mountApp(undefined);

      await router.push('/billing');

      expect(router.currentRoute.value.fullPath).toBe('/');
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/billing',
      });
    });

    it('starts a sign-in when a callback fails during a later guarded navigation', async () => {
      let fail: (error: Error) => void = () => {};
      client.processCallback.mockReturnValue(
        new Promise<void>((_resolve, reject) => {
          fail = reject;
        })
      );
      const router = await mountApp(undefined);
      const navigation = router.push('/dashboard');
      await flushPromises();

      fail(new Error('access_denied'));
      await navigation;

      expect(router.currentRoute.value.fullPath).toBe('/');
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('starts a sign-in on a guarded link after a failed callback', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const router = await mountApp(undefined);

      await router.push('/billing');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/billing',
      });
    });

    it('only skips the sign-in on the first navigation after a failed callback', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        {
          path: '/',
          component: page('home'),
          beforeEnter: routeGuard({ onAccessDenied: '/denied' }),
        },
        { path: '/denied', component: page('denied') },
      ]);
      app.use(router).mount(document.createElement('div'));
      await router.isReady();
      await flushPromises();

      expect(router.currentRoute.value.fullPath).toBe('/denied');
      expect(client.signIn).not.toHaveBeenCalled();

      await router.push('/');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/',
      });
    });

    it('starts a sign-in after a failed callback on a path without a route', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        {
          path: '/dashboard',
          component: page('dashboard'),
          beforeEnter: routeGuard(),
        },
      ]);
      app.use(router).mount(document.createElement('div'));
      await router.isReady();
      await flushPromises();

      await router.push('/dashboard');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
      warn.mockRestore();
    });

    it('starts a sign-in once a navigation succeeds after a cancelled first navigation', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        { path: '/', component: page('home'), beforeEnter: routeGuard() },
        { path: '/about', component: page('about') },
      ]);
      app.use(router).mount(document.createElement('div'));
      await flushPromises();

      expect(client.signIn).not.toHaveBeenCalled();

      await router.push('/about');
      await router.push('/');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/',
      });
    });

    it('starts a sign-in on a guarded link after a cancelled first navigation', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        { path: '/', component: page('home'), beforeEnter: routeGuard() },
        {
          path: '/dashboard',
          component: page('dashboard'),
          beforeEnter: routeGuard(),
        },
      ]);
      app.use(router).mount(document.createElement('div'));
      await flushPromises();

      expect(client.signIn).not.toHaveBeenCalled();

      await router.push('/dashboard');

      expect(client.signIn).toHaveBeenCalledTimes(1);
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('starts no sign-in when onAccessDenied leads to another guarded route on the first navigation', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        {
          path: '/',
          component: page('home'),
          beforeEnter: routeGuard({ onAccessDenied: '/denied' }),
        },
        {
          path: '/denied',
          component: page('denied'),
          beforeEnter: routeGuard(),
        },
      ]);
      app.use(router).mount(document.createElement('div'));
      await flushPromises();

      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('starts a sign-in on the first guarded link of a router installed after the plugin', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        { path: '/', component: page('home') },
        {
          path: '/dashboard',
          component: page('dashboard'),
          beforeEnter: routeGuard(),
        },
      ]);
      await flushPromises();
      app.use(router).mount(document.createElement('div'));
      await router.isReady();

      await router.push('/dashboard');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/dashboard',
      });
    });

    it('tracks the navigations of a router installed after the plugin', async () => {
      client.processCallback.mockRejectedValue(new Error('access_denied'));
      const { app, router } = mountRoutes([
        {
          path: '/',
          component: page('home'),
          beforeEnter: routeGuard({ onAccessDenied: '/denied' }),
        },
        { path: '/denied', component: page('denied') },
      ]);
      await flushPromises();
      app.use(router).mount(document.createElement('div'));
      await router.isReady();
      await flushPromises();

      expect(router.currentRoute.value.fullPath).toBe('/denied');

      await router.push('/');

      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/',
      });
    });

    it('explains that it must be called before any await in a navigation guard', async () => {
      const router = await mountApp(aSession());
      const requireAuth = routeGuard();
      router.beforeEach(async to => {
        await Promise.resolve();
        return requireAuth(to);
      });
      router.onError((): void => {});

      await expect(router.push('/dashboard')).rejects.toThrow(
        'The guard returned by routeGuard() must be called synchronously inside a vue-router navigation guard, before any await.'
      );
    });

    it('works when the router is installed before the plugin', async () => {
      const router = await mountApp(aSession(), 'router-first');

      await router.push('/dashboard');

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });

    it('returns to the guarded route after a redirect callback without deadlocking', async () => {
      window.history.replaceState(null, '', '/?code=abc&state=xyz');
      client.processCallback.mockImplementation(async () => {
        await Promise.resolve();
        client.emit(aSession());
        const postCallback = getClientOptions().postCallback as PostCallback;
        await postCallback({
          mode: 'redirect',
          state: 'xyz',
          returnUrl: '/dashboard',
        });
      });

      const router = await mountApp(undefined);

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('lets a consumer postCallback await a navigation into a guarded route', async () => {
      const processed = vi.fn();
      client.processCallback.mockImplementation(async () => {
        await Promise.resolve();
        client.emit(aSession());
        const postCallback = getClientOptions().postCallback as PostCallback;
        await postCallback({ mode: 'redirect', returnUrl: '/dashboard' });
        processed();
      });

      const router = await mountApp(undefined, 'plugin-first', r => ({
        postCallback: async (state): Promise<void> => {
          await r.push(state.returnUrl ?? '/');
        },
      }));

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
      expect(processed).toHaveBeenCalledTimes(1);
      expect(client.signIn).not.toHaveBeenCalled();
    });

    it('starts one sign-in when a sign-out callback lands on a guarded route', async () => {
      window.history.replaceState(null, '', '/?tab=1&state=xyz');
      client.processCallback.mockImplementation(async () => {
        await Promise.resolve();
        client.emit(undefined);
        const postCallback = getClientOptions().postCallback as PostCallback;
        await postCallback({ mode: 'redirect', state: 'xyz', signOut: true });
      });
      const { app, router } = mountRoutes(
        [{ path: '/', component: page('home'), beforeEnter: routeGuard() }],
        '/?tab=1&state=xyz'
      );
      app.use(router).mount(document.createElement('div'));
      await flushPromises();

      expect(client.signIn).toHaveBeenCalledTimes(1);
      expect(client.signIn).toHaveBeenCalledWith({
        mode: 'redirect',
        returnUrl: '/?tab=1',
      });
    });
  });
});
