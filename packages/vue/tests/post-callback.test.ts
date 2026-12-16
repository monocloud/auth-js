/* eslint-disable import/no-extraneous-dependencies */
import { flushPromises } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { createApp, type App } from 'vue';
import {
  createRouter,
  createWebHashHistory,
  createWebHistory,
  type NavigationGuardWithThis,
  type Router,
} from 'vue-router';
import {
  captureFirstNavigation,
  createPostCallback,
  removeCallbackParams,
} from '../src/post-callback';

const callbackUrl = '/callback?code=abc&state=xyz#frag';

const currentUrl = (): string =>
  `${window.location.pathname}${window.location.search}${window.location.hash}`;

describe('default postCallback', () => {
  let app: App;
  let replace: Mock;
  let push: Mock;
  let isReady: Mock;

  const withRouter = (): void => {
    app.config.globalProperties.$router = {
      replace,
      push,
      isReady,
      currentRoute: { value: { fullPath: callbackUrl } },
    } as unknown as Router;
  };

  beforeEach(() => {
    app = createApp({});
    replace = vi.fn().mockResolvedValue(undefined);
    push = vi.fn().mockResolvedValue(undefined);
    isReady = vi.fn().mockResolvedValue(undefined);
    window.history.replaceState({ position: 3 }, '', callbackUrl);
  });

  it('only removes the callback parameters after a redirect without a returnUrl or a router', async () => {
    const assign = vi
      .spyOn(window.location, 'assign')
      .mockImplementation(() => {});

    await createPostCallback(app)({ mode: 'redirect', state: 'xyz' });

    expect(currentUrl()).toBe('/callback#frag');
    expect(assign).not.toHaveBeenCalled();
    assign.mockRestore();
  });

  it('keeps the rest of the query and the hash without a router', async () => {
    window.history.replaceState(
      null,
      '',
      '/callback?tab=1&code=abc&state=xyz#frag'
    );

    await createPostCallback(app)({ mode: 'redirect', state: 'xyz' });

    expect(currentUrl()).toBe('/callback?tab=1#frag');
  });

  it('keeps the existing history state when removing the callback parameters', async () => {
    await createPostCallback(app)({ mode: 'redirect', state: 'xyz' });

    expect(window.history.state).toEqual({ position: 3 });
  });

  it('captures the first navigation of a router installed before the plugin', async () => {
    withRouter();

    const firstNavigation = captureFirstNavigation(app);

    expect(isReady).toHaveBeenCalledTimes(1);
    await expect(firstNavigation).resolves.toBe(true);
  });

  it('captures no first navigation without a router', async () => {
    await expect(captureFirstNavigation(app)).resolves.toBeUndefined();
  });

  it('leaves a URL without callback parameters untouched', async () => {
    window.history.replaceState({ position: 3 }, '', '/search?q=foo#top');
    withRouter();

    await removeCallbackParams(app.config.globalProperties.$router as Router);

    expect(currentUrl()).toBe('/search?q=foo#top');
    expect(isReady).not.toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
  });

  it('removes the callback parameters with the router once it is ready', async () => {
    let ready: () => void = () => {};
    isReady.mockReturnValue(
      new Promise<void>(resolve => {
        ready = resolve;
      })
    );
    withRouter();

    const removing = createPostCallback(
      app,
      {},
      captureFirstNavigation(app)
    )({
      mode: 'redirect',
      state: 'xyz',
    });
    await flushPromises();

    expect(replace).not.toHaveBeenCalled();

    ready();
    await removing;

    expect(replace).toHaveBeenCalledWith('/callback#frag');
  });

  it("only removes the callback parameters from the URL when the router's first navigation fails", async () => {
    isReady.mockRejectedValue(new Error('navigation aborted'));
    withRouter();

    await expect(
      createPostCallback(app)({ mode: 'redirect', state: 'xyz' })
    ).resolves.toBeUndefined();

    expect(replace).not.toHaveBeenCalledWith('/callback#frag');
    expect(currentUrl()).toBe('/callback#frag');
  });

  it('removes the callback parameters when the returnUrl is on another origin', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    await createPostCallback(app)({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: 'https://evil.example.com/steal',
    });

    expect(currentUrl()).toBe('/callback#frag');
    warn.mockRestore();
  });

  describe('with vue-router', () => {
    const page = { render: (): null => null };

    const installRouter = (
      dashboardGuard?: NavigationGuardWithThis<undefined>
    ): Router => {
      window.history.replaceState(null, '', callbackUrl);
      const router = createRouter({
        history: createWebHistory(),
        routes: [
          { path: '/', component: page },
          { path: '/callback', component: page },
          { path: '/dashboard', component: page, beforeEnter: dashboardGuard },
        ],
      });
      app.use(router);
      return router;
    };

    it('goes to the application root after a redirect callback without a returnUrl', async () => {
      const router = installRouter();
      await router.isReady();

      await createPostCallback(app)({ mode: 'redirect', state: 'xyz' });

      expect(currentUrl()).toBe('/');
      expect(router.currentRoute.value.fullPath).toBe('/');
    });

    it('goes to the application root after a sign-out callback on the sign-in callback route', async () => {
      const router = installRouter();
      await router.isReady();

      await createPostCallback(app, {
        callbackPath: '/callback',
        signOutPath: '/callback',
      })({ mode: 'redirect', state: 'xyz', signOut: true });

      expect(currentUrl()).toBe('/');
      expect(router.currentRoute.value.fullPath).toBe('/');
    });

    it.each([
      ['/callback', '/callback/'],
      ['callback', '/callback'],
    ])(
      'treats callbackPath %s and signOutPath %s as the same route',
      async (callbackPath, signOutPath) => {
        const router = installRouter();
        await router.isReady();

        await createPostCallback(app, { callbackPath, signOutPath })({
          mode: 'redirect',
          state: 'xyz',
          signOut: true,
        });

        expect(currentUrl()).toBe('/');
        expect(router.currentRoute.value.fullPath).toBe('/');
      }
    );

    it('stays on a separate sign-out page after a sign-out callback without a returnUrl', async () => {
      window.history.replaceState(null, '', '/signed-out?state=xyz');
      const router = createRouter({
        history: createWebHistory(),
        routes: [
          { path: '/', component: page },
          { path: '/signed-out', component: page },
        ],
      });
      app.use(router);
      await router.isReady();

      await createPostCallback(app, {
        callbackPath: '/callback',
        signOutPath: '/signed-out',
      })({ mode: 'redirect', state: 'xyz', signOut: true });

      expect(currentUrl()).toBe('/signed-out');
      expect(router.currentRoute.value.fullPath).toBe('/signed-out');
    });

    it('stays on the current page after a local sign-out without a returnUrl', async () => {
      const router = installRouter();
      await router.push('/dashboard?tab=1');

      await createPostCallback(app)({ mode: 'redirect', signOut: true });

      expect(currentUrl()).toBe('/dashboard?tab=1');
      expect(router.currentRoute.value.fullPath).toBe('/dashboard?tab=1');
    });

    it('leaves the current page for the returnUrl after a local sign-out', async () => {
      const router = installRouter();
      await router.push('/dashboard');

      await createPostCallback(app)({
        mode: 'redirect',
        signOut: true,
        returnUrl: '/',
      });

      expect(currentUrl()).toBe('/');
      expect(router.currentRoute.value.fullPath).toBe('/');
      expect(window.history.state.back).toBe('/dashboard');
    });

    it('removes the callback parameters when the returnUrl navigation is blocked', async () => {
      const router = installRouter((): boolean => false);
      await router.isReady();

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(currentUrl()).toBe('/callback#frag');
      expect(router.currentRoute.value.fullPath).toBe('/callback#frag');
    });

    it("keeps the rest of the route's query and hash", async () => {
      const router = installRouter((): boolean => false);
      await router.replace('/callback?tab=1&code=abc&state=xyz#frag');

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(currentUrl()).toBe('/callback?tab=1#frag');
      expect(router.currentRoute.value.fullPath).toBe('/callback?tab=1#frag');
    });

    it('stays where the user went while the callback was being processed', async () => {
      const router = installRouter();
      await router.isReady();
      await router.push('/dashboard?tab=1');

      await createPostCallback(app)({ mode: 'redirect', state: 'xyz' });

      expect(currentUrl()).toBe('/dashboard?tab=1');
      expect(router.currentRoute.value.fullPath).toBe('/dashboard?tab=1');
    });

    it('follows the returnUrl when the first navigation redirects away from the callback route', async () => {
      window.history.replaceState(null, '', callbackUrl);
      const router = createRouter({
        history: createWebHistory(),
        routes: [
          { path: '/', component: page },
          { path: '/callback', redirect: '/' },
          { path: '/dashboard', component: page },
        ],
      });
      app.use(router);

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });

    const installRedirectingRouter = async (): Promise<Router> => {
      window.history.replaceState(null, '', callbackUrl);
      const router = createRouter({
        history: createWebHistory(),
        routes: [
          { path: '/', component: page },
          {
            path: '/callback',
            component: page,
            beforeEnter: (): string => '/',
          },
          { path: '/old', redirect: '/dashboard' },
          { path: '/dashboard', component: page },
        ],
      });
      app.use(router);
      await router.isReady();
      return router;
    };

    it('follows the returnUrl when a guard redirected the first navigation off the callback URL', async () => {
      const router = await installRedirectingRouter();

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(currentUrl()).toBe('/dashboard');
      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
    });

    it('stays where the user went after a guard redirected the first navigation', async () => {
      const router = await installRedirectingRouter();
      await router.push('/dashboard?tab=1');

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/',
      });

      expect(currentUrl()).toBe('/dashboard?tab=1');
    });

    it('stays where the user went when that route was reached through a redirect', async () => {
      const router = await installRedirectingRouter();
      await router.push('/old');

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/',
      });

      expect(currentUrl()).toBe('/dashboard');
    });

    const installAbortingRouter = (): void => {
      window.history.replaceState(null, '', callbackUrl);
      const router = createRouter({
        history: createWebHistory(),
        routes: [
          { path: '/', component: page },
          { path: '/callback', component: page },
          { path: '/dashboard', component: page },
        ],
      });
      let started = false;
      router.beforeEach((): boolean => {
        const allowed = started;
        started = true;
        return allowed;
      });
      app.use(router);
    };

    it('settles without waiting for another navigation when the first one was aborted', async () => {
      const firstNavigation = captureFirstNavigation(app);
      installAbortingRouter();
      await flushPromises();
      const settled = vi.fn();

      void Promise.resolve(
        createPostCallback(
          app,
          {},
          firstNavigation
        )({ mode: 'redirect', state: 'xyz', returnUrl: '/dashboard' })
      ).then(settled);
      await flushPromises();

      expect(settled).toHaveBeenCalledTimes(1);
      expect(currentUrl()).toBe('/dashboard');
    });

    it('settles when a router installed after the plugin already aborted its first navigation', async () => {
      const firstNavigation = captureFirstNavigation(app);
      await flushPromises();
      installAbortingRouter();
      await flushPromises();
      const settled = vi.fn();

      void Promise.resolve(
        createPostCallback(
          app,
          {},
          firstNavigation
        )({ mode: 'redirect', state: 'xyz', returnUrl: '/dashboard' })
      ).then(settled);

      await vi.waitFor(() => expect(settled).toHaveBeenCalledTimes(1));
      expect(currentUrl()).toBe('/dashboard');
    });

    it('removes the callback parameters that hash history keeps in the query', async () => {
      window.history.replaceState(null, '', '/?code=abc&state=xyz');
      const router = createRouter({
        history: createWebHashHistory(),
        routes: [
          { path: '/', component: page },
          { path: '/dashboard', component: page },
        ],
      });
      app.use(router);

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(currentUrl()).toBe('/#/dashboard');
    });

    it("keeps the callback parameters out of the router's first navigation", async () => {
      const router = installRouter((): boolean => false);

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });
      await router.isReady();

      expect(currentUrl()).toBe('/callback#frag');
      expect(router.currentRoute.value.fullPath).toBe('/callback#frag');
    });

    it('keeps the callback parameters out of the history of later navigations', async () => {
      const router = installRouter((): boolean => false);
      await router.isReady();

      await createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      });
      await router.push('/');

      expect(window.history.state.back).toBe('/callback#frag');
    });

    it('keeps the page the user was on in history after a popup sign-in', async () => {
      const router = installRouter();
      await router.push('/');

      await createPostCallback(app)({
        mode: 'popup',
        state: 'xyz',
        returnUrl: '/dashboard',
      });

      expect(router.currentRoute.value.fullPath).toBe('/dashboard');
      expect(window.history.state.back).toBe('/');
    });
  });

  it.each(['popup', 'silent'] as const)(
    'leaves the URL untouched after a %s callback without a returnUrl',
    mode => {
      withRouter();

      createPostCallback(app)({ mode });

      expect(currentUrl()).toBe(callbackUrl);
      expect(replace).not.toHaveBeenCalled();
    }
  );

  it('navigates to the returnUrl with the router', async () => {
    withRouter();

    await createPostCallback(app)({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: '/dashboard?tab=1#top',
    });

    expect(replace).toHaveBeenCalledWith('/dashboard?tab=1#top');
    expect(push).not.toHaveBeenCalled();
  });

  it('adds a history entry for the returnUrl after a popup callback', () => {
    withRouter();

    createPostCallback(app)({
      mode: 'popup',
      state: 'xyz',
      returnUrl: '/dashboard',
    });

    expect(push).toHaveBeenCalledWith('/dashboard');
    expect(replace).not.toHaveBeenCalled();
  });

  it('turns a same-origin absolute returnUrl into a router path', async () => {
    withRouter();

    await createPostCallback(app)({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: `${window.location.origin}/dashboard`,
    });

    expect(replace).toHaveBeenCalledWith('/dashboard');
  });

  it('resolves a relative returnUrl against the application URL, not the callback URL', async () => {
    window.history.replaceState(null, '', '/auth/callback?code=abc');
    withRouter();

    await createPostCallback(app)({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: 'dashboard',
    });

    expect(replace).toHaveBeenCalledWith('/dashboard');
  });

  it('resolves the returnUrl against a configured appUrl', async () => {
    window.history.replaceState(null, '', '/auth/callback?code=abc');
    withRouter();

    await createPostCallback(app, { appUrl: `${window.location.origin}/` })({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: 'dashboard',
    });

    expect(replace).toHaveBeenCalledWith('/dashboard');
  });

  it('checks the returnUrl origin against the configured appUrl', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    withRouter();

    await createPostCallback(app, { appUrl: 'https://app.example.com' })({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: `${window.location.origin}/dashboard`,
    });

    expect(replace).not.toHaveBeenCalledWith('/dashboard');
    expect(warn).toHaveBeenCalledTimes(1);
    warn.mockRestore();
  });

  it('uses a router installed after the post-callback was created', async () => {
    const postCallback = createPostCallback(app);
    withRouter();

    await postCallback({
      mode: 'redirect',
      state: 'xyz',
      returnUrl: '/dashboard',
    });

    expect(replace).toHaveBeenCalledWith('/dashboard');
  });

  it('waits for the router navigation to finish', async () => {
    let finish: () => void = () => {};
    push.mockReturnValue(
      new Promise<void>(resolve => {
        finish = resolve;
      })
    );
    withRouter();
    const settled = vi.fn();

    const navigating = Promise.resolve(
      createPostCallback(app)({ mode: 'popup', returnUrl: '/dashboard' })
    ).then(settled);
    await flushPromises();

    expect(settled).not.toHaveBeenCalled();

    finish();
    await navigating;

    expect(settled).toHaveBeenCalledTimes(1);
  });

  it('resolves when the router rejects the navigation', async () => {
    replace.mockRejectedValue(new Error('chunk failed to load'));
    withRouter();

    await expect(
      createPostCallback(app)({
        mode: 'redirect',
        state: 'xyz',
        returnUrl: '/dashboard',
      })
    ).resolves.toBeUndefined();
  });

  it('resolves when the router rejects a popup navigation', async () => {
    push.mockRejectedValue(new Error('chunk failed to load'));
    withRouter();

    await expect(
      createPostCallback(app)({
        mode: 'popup',
        state: 'xyz',
        returnUrl: '/dashboard',
      })
    ).resolves.toBeUndefined();
  });

  it('navigates the browser to the returnUrl without a router', async () => {
    const assign = vi
      .spyOn(window.location, 'assign')
      .mockImplementation(() => {});

    await createPostCallback(app)({
      mode: 'redirect',
      returnUrl: '/dashboard',
    });

    expect(assign).toHaveBeenCalledWith(`${window.location.origin}/dashboard`);
    assign.mockRestore();
  });

  it.each(['https://evil.example.com/steal', '//evil.example.com/steal'])(
    'ignores a returnUrl on another origin (%s)',
    async returnUrl => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const assign = vi
        .spyOn(window.location, 'assign')
        .mockImplementation(() => {});
      withRouter();

      await createPostCallback(app)({ mode: 'redirect', returnUrl });

      expect(replace).not.toHaveBeenCalledWith(expect.any(String));
      expect(assign).not.toHaveBeenCalled();
      expect(warn).toHaveBeenCalledWith(
        `Ignoring returnUrl "${returnUrl}" because it resolves to a different origin than the application.`
      );
      warn.mockRestore();
      assign.mockRestore();
    }
  );
});
