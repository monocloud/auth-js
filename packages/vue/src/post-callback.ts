import type {
  CallbackState,
  MonoCloudWebJSClientOptions,
  PostCallback,
} from '@monocloud/auth-web-js';
import {
  ensureLeadingSlash,
  removeTrailingSlash,
  stripCallbackParams,
} from '@monocloud/auth-web-js/internal';
import type { App } from 'vue';
import type { Router } from 'vue-router';

type PostCallbackOptions = Pick<
  MonoCloudWebJSClientOptions,
  'appUrl' | 'callbackPath' | 'signOutPath'
>;

const settleFirstNavigation = (router?: Router): Promise<boolean> | undefined =>
  router?.isReady().then(
    () => true,
    () => false
  );

export const captureFirstNavigation = (
  app: App
): Promise<boolean | undefined> => {
  const capture = (): Promise<boolean> | undefined =>
    settleFirstNavigation(
      app.config.globalProperties.$router as Router | undefined
    );

  return (
    capture() ??
    new Promise<boolean | undefined>(resolve => {
      queueMicrotask(() => resolve(capture()));
    })
  );
};

const settleLateNavigation = (router: Router): Promise<boolean> =>
  Promise.race([
    router.isReady().then(
      () => true,
      () => false
    ),
    new Promise<boolean>(resolve => {
      setTimeout(() => resolve(false));
    }),
  ]);

export const stripRouteCallbackParams = (fullPath: string): string => {
  const route = stripCallbackParams(new URL(fullPath, window.location.origin));

  return `${route.pathname}${route.search}${route.hash}`;
};

const hasCallbackParams = (url: string): boolean => {
  const { href } = new URL(url, window.location.origin);

  return stripCallbackParams(href).href !== href;
};

export const removeCallbackParams = async (
  router?: Router,
  firstNavigation?: Promise<boolean | undefined>
): Promise<boolean> => {
  const redirectedFrom = router?.currentRoute.value.redirectedFrom?.fullPath;

  if (
    !hasCallbackParams(window.location.href) &&
    !(redirectedFrom && hasCallbackParams(redirectedFrom))
  ) {
    return false;
  }

  const navigated =
    (await firstNavigation) ?? (router && (await settleLateNavigation(router)));

  if (router && navigated) {
    await router
      .replace(stripRouteCallbackParams(router.currentRoute.value.fullPath))
      .catch(() => {});
  }

  window.history.replaceState(
    window.history.state,
    '',
    stripCallbackParams(window.location.href).href
  );

  return true;
};

export const createPostCallback =
  (
    app: App,
    { appUrl, callbackPath = '/', signOutPath = '/' }: PostCallbackOptions = {},
    firstNavigation?: Promise<boolean | undefined>
  ): PostCallback =>
  async (state: CallbackState): Promise<void> => {
    const router = app.config.globalProperties.$router as Router | undefined;
    const isRedirectCallback = state.mode === 'redirect' && !!state.state;

    if (
      isRedirectCallback &&
      !(await removeCallbackParams(router, firstNavigation))
    ) {
      return;
    }

    const onCallbackPath =
      !state.signOut ||
      removeTrailingSlash(ensureLeadingSlash(signOutPath)) ===
        removeTrailingSlash(ensureLeadingSlash(callbackPath));
    const returnUrl =
      state.returnUrl ??
      (router && isRedirectCallback && onCallbackPath ? '/' : undefined);

    if (!returnUrl) {
      return;
    }

    const baseUrl = appUrl
      ? removeTrailingSlash(appUrl)
      : window.location.origin;
    const target = new URL(returnUrl, baseUrl);

    if (target.origin !== new URL(baseUrl).origin) {
      // eslint-disable-next-line no-console
      console.warn(
        `Ignoring returnUrl "${returnUrl}" because it resolves to a different origin than the application.`
      );
      return;
    }

    if (router) {
      const location = `${target.pathname}${target.search}${target.hash}`;

      if (isRedirectCallback) {
        await router.replace(location).catch(() => {});
        return;
      }

      await router.push(location).catch(() => {});
      return;
    }

    window.location.assign(target.href);
  };
