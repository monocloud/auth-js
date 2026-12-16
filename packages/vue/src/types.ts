import type {
  GetTokensOptions,
  MonoCloudSession,
  MonoCloudTokens,
  MonoCloudUser,
  MonoCloudWebJSClientOptions,
  RefreshOptions,
  SignInOptions,
  SignInSilentOptions,
  SignOutOptions,
} from '@monocloud/auth-web-js';
import type { App, DeepReadonly, Ref, UnwrapNestedRefs } from 'vue';
import type { createMonoCloud } from './create-monocloud';
import type { routeGuard } from './route-guard';
import type { useAuth } from './use-auth';

/**
 * The current authentication state.
 *
 * @remarks
 * Each field is a read-only Vue `ref`. See {@link useAuth}.
 *
 * @category Types
 */
export interface AuthState {
  /**
   * Flag indicating if the authentication state is still loading.
   */
  isLoading: Readonly<Ref<boolean>>;

  /**
   * Flag indicating if the user is authenticated.
   */
  isAuthenticated: Readonly<Ref<boolean>>;

  /**
   * Error encountered during authentication, if any.
   */
  error: Readonly<Ref<Error | undefined>>;

  /**
   * The authenticated user's information, if available.
   */
  user: Readonly<Ref<MonoCloudUser | undefined>>;

  /**
   * The current session, including tokens and the user, if available.
   */
  session: Readonly<Ref<MonoCloudSession | undefined>>;
}

/**
 * The current authentication state and the authentication actions.
 *
 * @category Types
 */
export interface MonoCloudAuth extends AuthState {
  /**
   * Initiates the sign-in flow.
   */
  signIn: (signInOptions?: SignInOptions) => Promise<void>;

  /**
   * Initiates the sign-out flow.
   */
  signOut: (signOutOptions?: SignOutOptions) => Promise<void>;

  /**
   * Completes a pending sign-in or sign-out callback on the current URL, for
   * use with `autoProcessCallback: false`. Rejects when the callback fails,
   * and sets `error`.
   */
  processCallback: () => Promise<void>;

  /**
   * Attempts to silently restore the session via a hidden iframe (`prompt=none`).
   */
  signInSilent: (
    signInSilentOptions?: SignInSilentOptions
  ) => Promise<MonoCloudSession>;

  /**
   * Refreshes the current session using the Refresh Token Grant.
   */
  refreshSession: (refreshOptions?: RefreshOptions) => Promise<void>;

  /**
   * Refetches the user's profile from the UserInfo endpoint and updates the session.
   */
  refetchUserInfo: () => Promise<void>;

  /**
   * Retrieves the active tokens, refreshing them if they have expired.
   */
  getTokens: (options?: GetTokensOptions) => Promise<MonoCloudTokens>;
}

/**
 * Group-based authorization options.
 *
 * @category Types
 */
export interface GroupOptions {
  /**
   * Groups the user must belong to. By default, the user must belong to **any** of the specified groups.
   */
  groups?: string[];

  /**
   * Name of the claim that contains groups in the user profile.
   *
   * @defaultValue 'groups'
   */
  groupsClaim?: string;

  /**
   * If `true`, the user must belong to **all** specified `groups` (instead of any).
   *
   * @defaultValue false
   */
  matchAll?: boolean;
}

/**
 * Options for {@link routeGuard}.
 *
 * @remarks
 * Combines the {@link GroupOptions} with the sign-in options used when an
 * unauthenticated user is sent to sign in. The guard always uses a redirect
 * sign-in that returns to the route being navigated to, so `mode` and
 * `returnUrl` cannot be set.
 *
 * @category Types
 */
export interface RouteGuardOptions
  extends GroupOptions, Omit<SignInOptions, 'mode' | 'returnUrl'> {
  /**
   * Route path to navigate to when access is denied. If omitted, the
   * navigation is cancelled. Use an unguarded route.
   */
  onAccessDenied?: string;
}

/**
 * Options for {@link createMonoCloud}.
 *
 * @category Types
 */
export interface MonoCloudPluginOptions extends MonoCloudWebJSClientOptions {
  /**
   * When `true` (the default), the plugin processes the OIDC callback
   * automatically when it is installed. Set it to `false` to process it
   * yourself on a dedicated route, with `<ProcessCallback />` or
   * `useAuth().processCallback()`, and point both `callbackPath` and
   * `signOutPath` at that route. `isLoading` then stays `true` on a callback
   * URL until the callback is processed, so don't put that call behind
   * anything that waits on `isLoading`, such as `<Protected>` or `routeGuard()`.
   *
   * @defaultValue true
   */
  autoProcessCallback?: boolean;
}

/**
 * The Vue plugin returned by {@link createMonoCloud}.
 *
 * @category Types
 */
export interface MonoCloudPlugin {
  /**
   * Installs the plugin into a Vue application. Called by `app.use()`.
   */
  install: (app: App) => void;
}

declare module 'vue' {
  interface ComponentCustomProperties {
    /**
     * The authentication state and actions for the Options API and templates.
     *
     * State fields are unwrapped and read-only, for example
     * `this.$monoCloud.isAuthenticated` is a `boolean`.
     */
    $monoCloud: DeepReadonly<UnwrapNestedRefs<MonoCloudAuth>>;
  }
}
