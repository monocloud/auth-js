// eslint-disable-next-line import/no-extraneous-dependencies
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MockWindow } from '@monocloud/auth-test-utils';
import type { CallbackState } from '../src';
import {
  CALLBACK_PARAMS,
  defaultPostCallback,
  stripCallbackParams,
} from '../src/utils/internal';

describe('Callback URL helpers', () => {
  describe('CALLBACK_PARAMS', () => {
    it('lists the OAuth 2.0 and OpenID Connect response parameters', () => {
      expect(CALLBACK_PARAMS).toEqual([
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
      ]);
    });
  });

  describe('stripCallbackParams()', () => {
    it('removes the response parameters from the query and keeps the rest as is', () => {
      const url = stripCallbackParams(
        'http://localhost:3000/callback?tab=2&code=abc&state=xyz&session_state=ss&iss=https%3A%2F%2Fexample.com&q=a%20b'
      );

      expect(url.href).toBe('http://localhost:3000/callback?tab=2&q=a%20b');
    });

    it('removes the error response parameters and an emptied query', () => {
      const url = stripCallbackParams(
        'http://localhost:3000/callback?error=access_denied&error_description=Denied&error_uri=https%3A%2F%2Fexample.com&state=xyz'
      );

      expect(url.href).toBe('http://localhost:3000/callback');
    });

    it('removes the implicit and hybrid parameters from a hash that carries state', () => {
      const url = stripCallbackParams(
        'http://localhost:3000/callback?tab=2#state=xyz&code=abc&access_token=at&id_token=it&token_type=Bearer&expires_in=600&scope=openid&refresh_token=rt&other=1'
      );

      expect(url.href).toBe('http://localhost:3000/callback?tab=2#other=1');
    });

    it('removes an emptied hash', () => {
      const url = stripCallbackParams(
        'http://localhost:3000/callback#state=xyz&access_token=at'
      );

      expect(url.href).toBe('http://localhost:3000/callback');
    });

    it.each([
      {
        context: 'a route',
        href: 'http://localhost:3000/callback#/search?q=a&state=CA&code=1',
      },
      { context: 'an anchor', href: 'http://localhost:3000/callback#section' },
      {
        context: 'parameters without state',
        href: 'http://localhost:3000/callback#access_token=at',
      },
    ])('leaves a hash with $context untouched', ({ href }) => {
      expect(stripCallbackParams(href).href).toBe(href);
    });

    it('matches decoded parameter names and keeps empty segments', () => {
      const url = stripCallbackParams(
        'http://localhost:3000/?co%64e=abc&a=1&&b=x+y&state'
      );

      expect(url.href).toBe('http://localhost:3000/?a=1&&b=x+y');
    });

    it('returns a stripped copy of a URL object', () => {
      const original = new URL(
        'http://localhost:3000/callback?code=abc&state=xyz'
      );

      const stripped = stripCallbackParams(original);

      expect(stripped).not.toBe(original);
      expect(stripped.href).toBe('http://localhost:3000/callback');
      expect(original.href).toBe(
        'http://localhost:3000/callback?code=abc&state=xyz'
      );
    });
  });

  describe('defaultPostCallback()', () => {
    let mockWindow: MockWindow;

    const redirectState: CallbackState = { mode: 'redirect', state: 'xyz' };

    beforeEach(() => {
      mockWindow = new MockWindow();
    });

    afterEach(() => {
      mockWindow.restore();
    });

    it('removes the response parameters after a redirect callback and keeps history.state', () => {
      mockWindow
        .setPathname('/callback')
        .setSearch('?tab=2&code=abc&state=xyz&iss=issuer')
        .setHash('#top')
        .assert();

      const historyState = { position: 3 };
      Object.assign(window.history, { state: historyState });

      defaultPostCallback(redirectState, 'http://localhost:3000');

      expect(window.history.replaceState).toHaveBeenCalledExactlyOnceWith(
        historyState,
        '',
        'http://localhost:3000/callback?tab=2#top'
      );
    });

    it('does not replace the history entry when there is nothing to remove', () => {
      mockWindow.setPathname('/callback').setSearch('?tab=2').assert();

      defaultPostCallback(redirectState, 'http://localhost:3000');

      expect(window.history.replaceState).not.toHaveBeenCalled();
    });

    it.each([
      { context: 'a popup sign-in', state: { mode: 'popup', state: 'xyz' } },
      { context: 'a silent sign-in', state: { mode: 'silent', state: 'xyz' } },
      {
        context: 'a redirect state without a state',
        state: { mode: 'redirect' },
      },
    ])('leaves the URL alone after $context', ({ state }) => {
      mockWindow
        .setPathname('/callback')
        .setSearch('?code=abc&state=xyz')
        .assert();

      defaultPostCallback(state as CallbackState, 'http://localhost:3000');

      expect(window.history.replaceState).not.toHaveBeenCalled();
      expect(window.location.href).toBe(
        'http://localhost:3000/callback?code=abc&state=xyz'
      );
    });

    it('navigates to a returnUrl on the origin of appUrl', () => {
      mockWindow
        .setPathname('/callback')
        .setSearch('?code=abc&state=xyz')
        .assert();

      defaultPostCallback(
        { ...redirectState, returnUrl: '/dashboard?tab=2' },
        'http://localhost:3000'
      );

      expect(window.location.href).toBe(
        'http://localhost:3000/dashboard?tab=2'
      );
      expect(window.history.replaceState).not.toHaveBeenCalled();
    });

    it.each([
      {
        context: 'resolves to a different origin',
        returnUrl: 'https://evil.com/phish',
        warning: 'different origin',
      },
      {
        context: 'cannot be resolved',
        returnUrl: 'http://[',
        warning: 'cannot be resolved',
      },
      {
        context: 'is an empty scheme-relative URL',
        returnUrl: '//',
        warning: 'cannot be resolved',
      },
    ])(
      'warns and cleans up the URL instead when the returnUrl $context',
      ({ returnUrl, warning }) => {
        const warn = vi.spyOn(console, 'warn');

        mockWindow
          .setPathname('/callback')
          .setSearch('?code=abc&state=xyz')
          .assert();

        expect(() =>
          defaultPostCallback(
            { ...redirectState, returnUrl },
            'http://localhost:3000'
          )
        ).not.toThrow();

        expect(warn).toHaveBeenCalledExactlyOnceWith(
          expect.stringContaining(warning)
        );
        expect(window.location.href).toBe(
          'http://localhost:3000/callback?code=abc&state=xyz'
        );
        expect(window.history.replaceState).toHaveBeenCalledExactlyOnceWith(
          undefined,
          '',
          'http://localhost:3000/callback'
        );
      }
    );
  });
});
