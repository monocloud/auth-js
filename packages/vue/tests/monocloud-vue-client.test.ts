/* eslint-disable import/no-extraneous-dependencies */
import type { MonoCloudTokens, PostCallback } from '@monocloud/auth-web-js';
import { flushPromises } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { isRef } from 'vue';
import { MonoCloudVueClient } from '../src/monocloud-vue-client';
import {
  aSession,
  getClientOptions,
  makeMockClient,
  pluginOptions,
  setMockClient,
  type MockClient,
} from './utils';

describe('MonoCloudVueClient', () => {
  let client: MockClient;

  beforeEach(() => {
    client = makeMockClient();
    setMockClient(client);
  });

  describe('construction', () => {
    it('creates the web-js client with the given options', () => {
      const vueClient = new MonoCloudVueClient(pluginOptions);

      expect(vueClient.client).toBe(client);
      expect(getClientOptions()).toEqual({
        ...pluginOptions,
        postCallback: expect.any(Function),
      });
    });

    it('starts loading and unauthenticated', () => {
      const { auth } = new MonoCloudVueClient(pluginOptions);

      expect(auth.isLoading.value).toBe(true);
      expect(auth.isAuthenticated.value).toBe(false);
      expect(auth.user.value).toBeUndefined();
      expect(auth.session.value).toBeUndefined();
      expect(auth.error.value).toBeUndefined();
    });

    it('exposes the state as refs alongside the actions', () => {
      const { auth } = new MonoCloudVueClient(pluginOptions);

      expect(Object.keys(auth).sort()).toEqual(
        [
          'error',
          'getTokens',
          'isAuthenticated',
          'isLoading',
          'processCallback',
          'refetchUserInfo',
          'refreshSession',
          'session',
          'signIn',
          'signInSilent',
          'signOut',
          'user',
        ].sort()
      );
      expect(isRef(auth.isLoading)).toBe(true);
      expect(isRef(auth.isAuthenticated)).toBe(true);
      expect(isRef(auth.user)).toBe(true);
      expect(isRef(auth.session)).toBe(true);
      expect(isRef(auth.error)).toBe(true);
    });

    it('keeps the actions working when destructured', async () => {
      const { auth } = new MonoCloudVueClient(pluginOptions);
      const { signIn, refreshSession } = auth;

      await signIn();
      await refreshSession();

      expect(client.signIn).toHaveBeenCalledTimes(1);
      expect(client.refreshSession).toHaveBeenCalledTimes(1);
    });
  });

  describe('session changes', () => {
    it('starts from the stored session', async () => {
      const session = aSession();
      client.getSession.mockResolvedValue(session);
      const { auth } = new MonoCloudVueClient(pluginOptions);

      await flushPromises();

      expect(client.onSessionChange).toHaveBeenCalledTimes(1);
      expect(auth.isLoading.value).toBe(false);
      expect(auth.isAuthenticated.value).toBe(true);
      expect(auth.user.value?.sub).toBe('user-1');
      expect(auth.session.value).toBe(session);
    });

    it('follows every session change the client notifies', async () => {
      const { auth } = new MonoCloudVueClient(pluginOptions);
      await flushPromises();

      client.emit(aSession());

      expect(auth.isAuthenticated.value).toBe(true);
      expect(auth.user.value?.email).toBe('user@example.com');

      client.emit(undefined);

      expect(auth.isAuthenticated.value).toBe(false);
      expect(auth.user.value).toBeUndefined();
    });

    it('derives isAuthenticated from session presence, without consulting tokens', () => {
      const { auth } = new MonoCloudVueClient(pluginOptions);

      client.emit(aSession({ accessTokens: [] }));

      expect(auth.isAuthenticated.value).toBe(true);
      expect(client.getTokens).not.toHaveBeenCalled();
    });

    it('clears a previous error', async () => {
      client.signOut.mockRejectedValue(new Error('signout failed'));
      const { auth } = new MonoCloudVueClient(pluginOptions);
      await auth.signOut();

      client.emit(aSession());

      expect(auth.error.value).toBeUndefined();
      expect(auth.isAuthenticated.value).toBe(true);
    });
  });

  describe('processCallback', () => {
    it('keeps loading through session changes until the callback settles', async () => {
      let finish: () => void = () => {};
      client.processCallback.mockReturnValue(
        new Promise<void>(resolve => {
          finish = resolve;
        })
      );
      const vueClient = new MonoCloudVueClient(pluginOptions);

      const processing = vueClient.processCallback();
      await flushPromises();
      client.emit(aSession());

      expect(vueClient.auth.isLoading.value).toBe(true);
      expect(vueClient.auth.isAuthenticated.value).toBe(true);

      finish();
      await processing;

      expect(client.processCallback).toHaveBeenCalledTimes(1);
      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('leaves the loading state alone when called after loading has ended', async () => {
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await flushPromises();
      client.processCallback.mockReturnValue(new Promise<void>(() => {}));

      void vueClient.processCallback();

      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('ends loading before running the post-callback', async () => {
      const seen: boolean[] = [];
      const postCallback = vi.fn();
      client.processCallback.mockImplementation(() => {
        client.emit(aSession());
        return (getClientOptions().postCallback as PostCallback)({
          mode: 'redirect',
        });
      });
      const vueClient = new MonoCloudVueClient({
        ...pluginOptions,
        postCallback,
      });
      postCallback.mockImplementation(() => {
        seen.push(
          vueClient.auth.isLoading.value,
          vueClient.auth.isAuthenticated.value
        );
      });

      await vueClient.processCallback();

      expect(postCallback).toHaveBeenCalledWith({ mode: 'redirect' });
      expect(seen).toEqual([false, true]);
    });

    it('ends loading before the post-callback when none is configured', async () => {
      client.getSession.mockReturnValue(new Promise(() => {}));
      const vueClient = new MonoCloudVueClient(pluginOptions);

      await (getClientOptions().postCallback as PostCallback)({
        mode: 'popup',
      });

      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('records the error, keeps the session and rethrows on failure', async () => {
      const err = new Error('bad state');
      client.getSession.mockResolvedValue(aSession());
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await flushPromises();
      client.processCallback.mockRejectedValue(err);

      await expect(vueClient.processCallback()).rejects.toBe(err);

      expect(vueClient.auth.isLoading.value).toBe(false);
      expect(vueClient.auth.isAuthenticated.value).toBe(true);
      expect(vueClient.auth.error.value).toBe(err);
      expect(vueClient.callbackFailed).toBe(true);
    });

    it('removes the callback parameters on failure without waiting for it', async () => {
      const err = new Error('bad state');
      const removeCallbackParams = vi.fn(() => new Promise<void>(() => {}));
      client.processCallback.mockRejectedValue(err);
      const vueClient = new MonoCloudVueClient(
        pluginOptions,
        removeCallbackParams
      );

      await expect(vueClient.processCallback()).rejects.toBe(err);

      expect(removeCallbackParams).toHaveBeenCalledTimes(1);
      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('only removes the callback parameters after a failure', async () => {
      const removeCallbackParams = vi.fn().mockResolvedValue(undefined);
      const vueClient = new MonoCloudVueClient(
        pluginOptions,
        removeCallbackParams
      );

      await vueClient.processCallback();

      expect(removeCallbackParams).not.toHaveBeenCalled();
    });
  });

  describe('signIn', () => {
    it('forwards the options', async () => {
      const vueClient = new MonoCloudVueClient(pluginOptions);

      await vueClient.signIn({ mode: 'popup' });

      expect(client.signIn).toHaveBeenCalledWith({ mode: 'popup' });
      expect(vueClient.auth.error.value).toBeUndefined();
    });

    it('does not set the loading state while a sign-in is in progress', async () => {
      client.signIn.mockReturnValue(new Promise<void>(() => {}));
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await flushPromises();

      void vueClient.signIn({ mode: 'popup' });

      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('captures the error without rethrowing and keeps the session', async () => {
      const err = new Error('popup blocked');
      client.getSession.mockResolvedValue(aSession());
      client.signIn.mockRejectedValue(err);
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await flushPromises();

      await expect(vueClient.signIn()).resolves.toBeUndefined();

      expect(vueClient.auth.error.value).toBe(err);
      expect(vueClient.auth.isAuthenticated.value).toBe(true);
    });

    it('clears a previous error once a sign-in succeeds', async () => {
      client.signIn.mockRejectedValueOnce(new Error('popup blocked'));
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await vueClient.signIn({ mode: 'popup' });

      await vueClient.signIn();

      expect(vueClient.auth.error.value).toBeUndefined();
    });
  });

  describe('signIn while a callback is processed', () => {
    const pendingCallback = (): (() => void) => {
      let finish: () => void = () => {};
      client.processCallback.mockReturnValue(
        new Promise<void>(resolve => {
          finish = resolve;
        })
      );
      return () => finish();
    };

    it('starts a sign-in on every call outside a callback', async () => {
      const vueClient = new MonoCloudVueClient(pluginOptions);

      await vueClient.signIn();
      await vueClient.signIn();

      expect(client.signIn).toHaveBeenCalledTimes(2);
    });

    it('starts one sign-in', async () => {
      pendingCallback();
      const vueClient = new MonoCloudVueClient(pluginOptions);
      void vueClient.processCallback();

      await vueClient.signIn({ returnUrl: '/dashboard' });
      await vueClient.signIn({ returnUrl: '/' });

      expect(vueClient.processingCallback).toBe(true);
      expect(client.signIn).toHaveBeenCalledTimes(1);
      expect(client.signIn).toHaveBeenCalledWith({ returnUrl: '/dashboard' });
    });

    it('starts a sign-in again once the callback has settled', async () => {
      const finish = pendingCallback();
      const vueClient = new MonoCloudVueClient(pluginOptions);
      const processing = vueClient.processCallback();
      await vueClient.signIn();

      finish();
      await processing;
      await vueClient.signIn();

      expect(vueClient.processingCallback).toBe(false);
      expect(client.signIn).toHaveBeenCalledTimes(2);
    });

    it('lets a failed sign-in be tried again', async () => {
      pendingCallback();
      const vueClient = new MonoCloudVueClient(pluginOptions);
      void vueClient.processCallback();
      client.signIn.mockRejectedValueOnce(new Error('popup closed'));

      await vueClient.signIn({ mode: 'popup' });
      await vueClient.signIn();

      expect(client.signIn).toHaveBeenCalledTimes(2);
    });
  });

  describe('signOut', () => {
    it('forwards the options', async () => {
      const vueClient = new MonoCloudVueClient(pluginOptions);

      await vueClient.signOut({ mode: 'popup' });

      expect(client.signOut).toHaveBeenCalledWith({ mode: 'popup' });
      expect(vueClient.auth.error.value).toBeUndefined();
    });

    it('does not set the loading state while a sign-out is in progress', async () => {
      client.signOut.mockReturnValue(new Promise<void>(() => {}));
      const vueClient = new MonoCloudVueClient(pluginOptions);
      await flushPromises();

      void vueClient.signOut({ mode: 'popup' });

      expect(vueClient.auth.isLoading.value).toBe(false);
    });

    it('captures the error without rethrowing on failure', async () => {
      const err = new Error('signout failed');
      client.signOut.mockRejectedValue(err);
      const vueClient = new MonoCloudVueClient(pluginOptions);

      await expect(vueClient.signOut()).resolves.toBeUndefined();

      expect(vueClient.auth.error.value).toBe(err);
    });
  });

  describe('signInSilent, refreshSession, refetchUserInfo and getTokens', () => {
    it('forward the options to the client and return its result', async () => {
      const session = aSession();
      const tokens = { isExpired: false } as MonoCloudTokens;
      client.signInSilent.mockResolvedValue(session);
      client.getTokens.mockResolvedValue(tokens);
      const { auth } = new MonoCloudVueClient(pluginOptions);

      await expect(auth.signInSilent({ maxAge: 60 })).resolves.toBe(session);
      await expect(
        auth.refreshSession({ refreshGrantOptions: { scopes: 'openid' } })
      ).resolves.toBeUndefined();
      await expect(auth.refetchUserInfo()).resolves.toBeUndefined();
      await expect(auth.getTokens({ forceRefresh: true })).resolves.toBe(
        tokens
      );

      expect(client.signInSilent).toHaveBeenCalledWith({ maxAge: 60 });
      expect(client.refreshSession).toHaveBeenCalledWith({
        refreshGrantOptions: { scopes: 'openid' },
      });
      expect(client.refetchUserInfo).toHaveBeenCalledTimes(1);
      expect(client.getTokens).toHaveBeenCalledWith({ forceRefresh: true });
    });

    it.each([
      'signInSilent',
      'refreshSession',
      'refetchUserInfo',
      'getTokens',
    ] as const)(
      'propagates a %s rejection without touching the state',
      async action => {
        const err = new Error(`${action} failed`);
        client[action].mockRejectedValue(err);
        const { auth } = new MonoCloudVueClient(pluginOptions);
        await flushPromises();

        await expect(auth[action]()).rejects.toBe(err);

        expect(auth.isLoading.value).toBe(false);
        expect(auth.error.value).toBeUndefined();
      }
    );
  });
});
