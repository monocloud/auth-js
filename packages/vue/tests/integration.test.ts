/* eslint-disable import/no-extraneous-dependencies */
import { fetchBuilder, generateIdToken } from '@monocloud/auth-test-utils';
import { MonoCloudOPError } from '@monocloud/auth-web-js';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import {
  createApp,
  defineComponent,
  h,
  type App,
  type Component,
  type VNode,
} from 'vue';
import {
  createRouter,
  createWebHistory,
  RouterView,
  type Router,
  type RouteRecordRaw,
} from 'vue-router';
import { ProcessCallback } from '../src/components/process-callback';
import { createMonoCloud } from '../src/create-monocloud';
import { routeGuard } from '../src/route-guard';
import type { MonoCloudAuth, MonoCloudPluginOptions } from '../src/types';
import { useAuth } from '../src/use-auth';

vi.unmock('@monocloud/auth-web-js');

interface Page {
  router: Router;
  auth: MonoCloudAuth;
}

const page = (name: string): Component =>
  defineComponent({ name, render: () => h('div', name) });

const currentUrl = (): string =>
  `${window.location.pathname}${window.location.search}${window.location.hash}`;

const settle = (): Promise<void> =>
  new Promise(resolve => {
    setTimeout(resolve, 50);
  });

describe('with the real web-js client and vue-router', () => {
  let app: App | undefined;
  let assign: MockInstance<typeof window.location.assign>;

  const load = (
    url: string,
    routes: RouteRecordRaw[],
    options: Partial<MonoCloudPluginOptions> = {}
  ): Page => {
    app?.unmount();
    window.history.replaceState(null, '', url);

    const router = createRouter({ history: createWebHistory(), routes });
    let auth = {} as MonoCloudAuth;

    app = createApp(
      defineComponent({
        setup(): () => VNode {
          auth = useAuth();
          return () => h(RouterView);
        },
      })
    );
    app.use(router).use(
      createMonoCloud({
        tenantDomain: 'https://example.com',
        clientId: 'clientId',
        ...options,
      })
    );
    app.mount(document.createElement('div'));

    return { router, auth };
  };

  const redirect = (): URL => new URL(String(assign.mock.lastCall?.[0]));

  const signInFrom = async (
    url: string,
    routes: RouteRecordRaw[],
    options: Partial<MonoCloudPluginOptions> = {}
  ): Promise<Page> => {
    fetchBuilder().configureMetadata().createSpy();
    load(url, routes, options);
    await vi.waitFor(() => {
      expect(assign).toHaveBeenCalledTimes(1);
    });

    const authorize = redirect().searchParams;
    assign.mockClear();
    fetchBuilder()
      .configureMetadata()
      .configureTokenEndpoint({
        idToken: await generateIdToken({
          nonce: authorize.get('nonce') ?? undefined,
        }),
      })
      .configureJwks()
      .configureUserinfo()
      .createSpy();

    const loaded = load(
      `${options.callbackPath ?? '/'}?code=code&state=${authorize.get('state')}`,
      routes,
      options
    );
    await vi.waitFor(() => {
      expect(loaded.auth.isAuthenticated.value).toBe(true);
    });

    return loaded;
  };

  const routes: RouteRecordRaw[] = [
    { path: '/', component: page('home') },
    {
      path: '/dashboard',
      component: page('dashboard'),
      beforeEnter: routeGuard(),
    },
  ];

  const guardedRoutes: RouteRecordRaw[] = [
    { path: '/', component: page('home'), beforeEnter: routeGuard() },
  ];

  beforeEach(() => {
    assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    app?.unmount();
    app = undefined;
    window.localStorage.clear();
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('signs in from a guarded deep link and returns to it', async () => {
    const { router, auth } = await signInFrom('/dashboard?tab=1', routes);

    await vi.waitFor(() => {
      expect(router.currentRoute.value.fullPath).toBe('/dashboard?tab=1');
    });
    expect(currentUrl()).toBe('/dashboard?tab=1');
    expect(auth.isLoading.value).toBe(false);
    expect(auth.user.value?.sub).toBe('sub');
    expect(auth.error.value).toBeUndefined();
    expect(assign).not.toHaveBeenCalled();
  });

  it('restores the session on the next page load without a sign-in', async () => {
    await signInFrom('/dashboard', routes);

    const { router, auth } = load('/dashboard', routes);

    await vi.waitFor(() => {
      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });
    expect(auth.isAuthenticated.value).toBe(true);
    expect(assign).not.toHaveBeenCalled();
  });

  it('starts no second sign-in when the sign-in is denied on a guarded route', async () => {
    fetchBuilder().configureMetadata().createSpy();
    load('/', guardedRoutes);
    await vi.waitFor(() => {
      expect(assign).toHaveBeenCalledTimes(1);
    });
    const state = redirect().searchParams.get('state');
    assign.mockClear();

    const { auth } = load(
      `/?error=access_denied&state=${state}`,
      guardedRoutes
    );

    await vi.waitFor(() => {
      expect(auth.error.value).toBeInstanceOf(MonoCloudOPError);
    });
    await settle();
    expect(auth.isLoading.value).toBe(false);
    expect(auth.isAuthenticated.value).toBe(false);
    expect(currentUrl()).toBe('/');
    expect(assign).not.toHaveBeenCalled();
  });

  it('starts one sign-in after a sign-out returns to a guarded route', async () => {
    const { auth } = await signInFrom('/', guardedRoutes);
    await auth.signOut();
    const signOutState = redirect().searchParams.get('state');
    assign.mockClear();
    fetchBuilder().configureMetadata().createSpy();

    load(`/?state=${signOutState}`, guardedRoutes);

    await vi.waitFor(() => {
      expect(assign).toHaveBeenCalledTimes(1);
    });
    await settle();
    expect(assign).toHaveBeenCalledTimes(1);
    expect(redirect().pathname).toBe('/connect/authorize');
    expect(currentUrl()).toBe('/');
  });

  it('returns to a clean URL after signing in again from a sign-out callback', async () => {
    const { auth } = await signInFrom('/', guardedRoutes);
    await auth.signOut();
    const signOutState = redirect().searchParams.get('state');
    assign.mockClear();

    const { router } = await signInFrom(
      `/?state=${signOutState}`,
      guardedRoutes
    );

    await vi.waitFor(() => {
      expect(router.currentRoute.value.matched).toHaveLength(1);
    });
    expect(currentUrl()).toBe('/');
  });

  it('completes the callback on a dedicated route in manual mode', async () => {
    const options = {
      autoProcessCallback: false,
      callbackPath: '/callback',
      signOutPath: '/callback',
    };

    const { router, auth } = await signInFrom(
      '/dashboard',
      [...routes, { path: '/callback', component: ProcessCallback }],
      options
    );

    await vi.waitFor(() => {
      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });
    expect(currentUrl()).toBe('/dashboard');
    expect(auth.isLoading.value).toBe(false);
  });

  it('returns to the requested route when an app guard redirects the callback URL', async () => {
    const { router } = await signInFrom('/dashboard', [
      ...routes.slice(1),
      {
        path: '/',
        component: page('root'),
        beforeEnter: (): string => '/home',
      },
      { path: '/home', component: page('home') },
    ]);

    await vi.waitFor(() => {
      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });
    expect(currentUrl()).toBe('/dashboard');
  });
});
