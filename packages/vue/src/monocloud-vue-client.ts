import {
  MonoCloudWebJSClient,
  type MonoCloudSession,
  type MonoCloudWebJSClientOptions,
  type SignInOptions,
  type SignOutOptions,
} from '@monocloud/auth-web-js';
import { computed, shallowRef, type App } from 'vue';
import type { RouteLocationNormalizedLoaded, Router } from 'vue-router';
import type { MonoCloudAuth } from './types';

export class MonoCloudVueClient {
  public readonly client: MonoCloudWebJSClient;

  public readonly auth: MonoCloudAuth;

  public callbackFailed = false;

  public processingCallback = false;

  private readonly isLoading = shallowRef(true);

  private readonly session = shallowRef<MonoCloudSession>();

  private readonly error = shallowRef<Error>();

  private signInStarted = false;

  private readonly removeCallbackParams?: () => Promise<void>;

  private readonly app?: App;

  private router?: Router;

  private startLocation?: RouteLocationNormalizedLoaded;

  constructor(
    options: MonoCloudWebJSClientOptions,
    removeCallbackParams?: () => Promise<void>,
    app?: App
  ) {
    this.removeCallbackParams = removeCallbackParams;
    this.app = app;
    queueMicrotask(() => this.isFirstNavigation());

    this.client = new MonoCloudWebJSClient({
      ...options,
      postCallback: async (state): Promise<void> => {
        this.isLoading.value = false;
        await options.postCallback?.(state);
      },
    });

    this.client.onSessionChange(session => {
      this.session.value = session;
      this.error.value = undefined;
      this.callbackFailed = false;

      if (!this.processingCallback) {
        this.isLoading.value = false;
      }
    });

    this.auth = {
      isLoading: this.isLoading,
      isAuthenticated: computed(() => !!this.session.value),
      user: computed(() => this.session.value?.user),
      session: this.session,
      error: this.error,
      signIn: this.signIn.bind(this),
      signOut: this.signOut.bind(this),
      processCallback: this.processCallback.bind(this),
      signInSilent: this.client.signInSilent.bind(this.client),
      refreshSession: this.client.refreshSession.bind(this.client),
      refetchUserInfo: this.client.refetchUserInfo.bind(this.client),
      getTokens: this.client.getTokens.bind(this.client),
    };
  }

  isFirstNavigation(): boolean {
    const router = this.app?.config.globalProperties.$router as
      Router | undefined;

    if (router && !this.router) {
      this.router = router;
      this.startLocation = router.currentRoute.value.matched.length
        ? undefined
        : router.currentRoute.value;

      const settled = (): void => {
        this.startLocation = undefined;
      };

      void router.isReady().then(settled, settled);
    }

    return this.router?.currentRoute.value === this.startLocation;
  }

  async processCallback(): Promise<void> {
    this.processingCallback = true;

    try {
      await this.client.processCallback();
    } catch (e) {
      this.error.value = e as Error;
      this.callbackFailed = true;
      void this.removeCallbackParams?.();
      throw e;
    } finally {
      this.processingCallback = false;
      this.signInStarted = false;
      this.isLoading.value = false;
    }
  }

  async signIn(signInOptions?: SignInOptions): Promise<void> {
    if (this.signInStarted) {
      return;
    }

    this.signInStarted = this.processingCallback;

    try {
      await this.client.signIn(signInOptions);
      this.error.value = undefined;
    } catch (e) {
      this.error.value = e as Error;
      this.signInStarted = false;
    }
  }

  async signOut(signOutOptions?: SignOutOptions): Promise<void> {
    try {
      await this.client.signOut(signOutOptions);
    } catch (e) {
      this.error.value = e as Error;
    }
  }
}
