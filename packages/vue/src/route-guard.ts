import { MonoCloudJsError } from '@monocloud/auth-web-js';
import { isUserInGroup } from '@monocloud/auth-web-js/utils';
import { hasInjectionContext, watch } from 'vue';
import { injectClient } from './context';
import { stripRouteCallbackParams } from './post-callback';
import type { RouteGuardOptions } from './types';

/**
 * `routeGuard()` creates a vue-router navigation guard that only lets
 * authenticated users, and optionally members of specific groups, through.
 *
 * @remarks
 * Register the guard on a route with `beforeEnter`, or call it from
 * `router.beforeEach()`. It waits for the authentication state to load, then:
 *
 * - allows the navigation when the user is authenticated and meets the optional `groups` requirement,
 * - navigates to `onAccessDenied`, or cancels the navigation, when the user does not meet the `groups` requirement,
 * - otherwise starts a sign-in that returns to the requested route.
 *
 * Don't navigate to a guarded route from code while `useAuth().error` is set,
 * or a sign-in that keeps failing will loop.
 *
 * Requires vue-router 4.2 or later.
 *
 * @example Protecting a route
 *
 * ```ts:src/router.ts tab="Protecting a route" tab-group="routeGuard"
 * import { createRouter, createWebHistory } from "vue-router";
 * import { routeGuard } from "@monocloud/auth-vue";
 * import Home from "./views/Home.vue";
 * import Dashboard from "./views/Dashboard.vue";
 *
 * export const router = createRouter({
 *   history: createWebHistory(),
 *   routes: [
 *     { path: "/", component: Home },
 *     { path: "/dashboard", component: Dashboard, beforeEnter: routeGuard() },
 *   ],
 * });
 * ```
 *
 * @example With Groups
 *
 * ```ts:src/router.ts tab="With Groups" tab-group="routeGuard"
 * import { createRouter, createWebHistory } from "vue-router";
 * import { routeGuard } from "@monocloud/auth-vue";
 * import Home from "./views/Home.vue";
 * import Admin from "./views/Admin.vue";
 *
 * export const router = createRouter({
 *   history: createWebHistory(),
 *   routes: [
 *     { path: "/", component: Home },
 *     {
 *       path: "/admin",
 *       component: Admin,
 *       beforeEnter: routeGuard({ groups: ["admin"], onAccessDenied: "/" }),
 *     },
 *   ],
 * });
 * ```
 *
 * @example Global guard
 *
 * ```ts:src/router.ts tab="Global guard" tab-group="routeGuard"
 * import { createRouter, createWebHistory } from "vue-router";
 * import { routeGuard } from "@monocloud/auth-vue";
 * import { routes } from "./routes";
 *
 * export const router = createRouter({ history: createWebHistory(), routes });
 *
 * const requireAuth = routeGuard();
 *
 * router.beforeEach(to => (to.meta.requiresAuth ? requireAuth(to) : true));
 * ```
 *
 * @param options - Group requirements, and sign-in options for unauthenticated users.
 * @returns A navigation guard for `beforeEnter` or `router.beforeEach()`.
 *
 * @category Functions
 */
export const routeGuard = (
  options: RouteGuardOptions = {}
): ((to: { path: string; fullPath: string }) => Promise<boolean | string>) => {
  const { groups, groupsClaim, matchAll, onAccessDenied, ...signInOptions } =
    options;

  return async (to: {
    path: string;
    fullPath: string;
  }): Promise<boolean | string> => {
    if (!hasInjectionContext()) {
      throw new MonoCloudJsError(
        'The guard returned by routeGuard() must be called synchronously inside a vue-router navigation guard, before any await.'
      );
    }

    const client = injectClient('routeGuard()');
    const { isLoading, isAuthenticated, user, error } = client.auth;

    if (isLoading.value) {
      await new Promise<void>(resolve => {
        watch(isLoading, () => resolve(), { once: true });
      });
    }

    const redirectsToItself = onAccessDenied?.split(/[?#]/)[0] === to.path;
    const denied = (!redirectsToItself && onAccessDenied) ?? false;

    if (isAuthenticated.value && user.value) {
      if (!groups || isUserInGroup(user.value, groups, groupsClaim, matchAll)) {
        return true;
      }

      return denied;
    }

    const firstNavigation = client.isFirstNavigation();

    if (!(client.callbackFailed && firstNavigation)) {
      await client.signIn({
        ...signInOptions,
        mode: 'redirect',
        returnUrl: client.processingCallback
          ? stripRouteCallbackParams(to.fullPath)
          : to.fullPath,
      });
    }

    return error.value ? denied : false;
  };
};
