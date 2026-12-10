import { isPresent } from '@monocloud/auth-core/internal';
import type { CallbackState } from '../types';

/**
 * Names of the OAuth 2.0 and OpenID Connect response parameters that the authorization server adds to a callback URL.
 *
 * @example Detect Callback Parameters
 * ```typescript:src/router.ts
 * import { CALLBACK_PARAMS } from '@monocloud/auth-web-js/internal';
 *
 * const query = new URLSearchParams(window.location.search);
 * const hasCallbackParams = CALLBACK_PARAMS.some(name => query.has(name));
 * ```
 *
 * @category Functions
 */
export const CALLBACK_PARAMS: readonly string[] = [
  'code',
  'state',
  'session_state',
  'iss',
  'error',
  'error_description',
  'error_uri',
  'access_token',
  'id_token',
  'token_type',
  'expires_in',
  'scope',
  'refresh_token',
];

const removeCallbackParams = (params: string): string =>
  params
    .split('&')
    .filter(param => {
      const parsed = new URLSearchParams(param);
      return !CALLBACK_PARAMS.some(name => parsed.has(name));
    })
    .join('&');

/**
 * Returns a copy of a URL without the OAuth 2.0 and OpenID Connect response parameters.
 *
 * @example Clean Up The Current URL
 * ```typescript:src/router.ts
 * import { stripCallbackParams } from '@monocloud/auth-web-js/internal';
 *
 * const url = stripCallbackParams(window.location.href);
 *
 * history.replaceState(history.state, '', url.href);
 * ```
 *
 * @param url The URL to remove the response parameters from.
 * @returns A new `URL` without the response parameters.
 *
 * @category Functions
 */
export const stripCallbackParams = (url: string | URL): URL => {
  const stripped = new URL(url);

  if (stripped.search) {
    stripped.search = removeCallbackParams(stripped.search.slice(1));
  }

  const hash = stripped.hash.slice(1);

  if (!hash.startsWith('/') && new URLSearchParams(hash).has('state')) {
    stripped.hash = removeCallbackParams(hash);
  }

  return stripped;
};

export const removeCallbackParamsFromUrl = (): void => {
  const current = new URL(window.location.href);
  const stripped = stripCallbackParams(current);

  if (stripped.href !== current.href) {
    window.history.replaceState(window.history.state, '', stripped.href);
  }
};

export const resolveReturnUrl = (
  returnUrl: string,
  appUrl: string
): URL | undefined => {
  try {
    return new URL(returnUrl, appUrl);
  } catch {
    // eslint-disable-next-line no-console
    console.warn(
      `Ignoring returnUrl "${returnUrl}" because it cannot be resolved against appUrl.`
    );
    return undefined;
  }
};

/**
 * The default `postCallback` of `MonoCloudWebJSClient`, which runs when the client is created without one.
 *
 * @example Wrap The Default
 * ```typescript:src/auth.ts
 * import { MonoCloudWebJSClient } from '@monocloud/auth-web-js';
 * import { defaultPostCallback } from '@monocloud/auth-web-js/internal';
 *
 * const appUrl = 'https://example.com';
 *
 * export const client = new MonoCloudWebJSClient({
 *   tenantDomain: 'https://<your-tenant>',
 *   clientId: '<your-client-id>',
 *   appUrl,
 *   postCallback: state => {
 *     console.log(state.signOut ? 'Signed out' : 'Signed in');
 *     defaultPostCallback(state, appUrl);
 *   },
 * });
 * ```
 *
 * @param state The callback state passed to `postCallback`.
 * @param appUrl The application URL that `returnUrl` is resolved against and must share an origin with.
 *
 * @category Functions
 */
export const defaultPostCallback = (
  state: CallbackState,
  appUrl: string
): void => {
  const returnUrl = state.returnUrl
    ? resolveReturnUrl(state.returnUrl, appUrl)
    : undefined;

  if (returnUrl) {
    if (returnUrl.origin === new URL(appUrl).origin) {
      // eslint-disable-next-line no-console
      console.warn(
        'Warning: The default behavior for return URL is to perform a full page reload, which resets all data when using MemoryStorage. To integrate with a client-side router, pass a custom postCallback() function during client initialization.'
      );
      window.location.href = returnUrl.href;
      return;
    }

    // eslint-disable-next-line no-console
    console.warn(
      `Ignoring returnUrl "${state.returnUrl}" because it resolves to a different origin than appUrl.`
    );
  }

  if (state.mode === 'redirect' && isPresent(state.state)) {
    removeCallbackParamsFromUrl();
  }
};
