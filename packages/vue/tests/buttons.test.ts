/* eslint-disable import/no-extraneous-dependencies */
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { defineComponent } from 'vue';
import { SignIn, type SignInProps } from '../src/components/signin';
import { SignOut, type SignOutProps } from '../src/components/signout';
import { SignUp, type SignUpProps } from '../src/components/signup';

const { useAuthMock } = vi.hoisted(() => ({ useAuthMock: vi.fn() }));

vi.mock('../src/use-auth', () => ({ useAuth: useAuthMock }));

const signIn = vi.fn();
const signOut = vi.fn();

describe('button components', () => {
  beforeEach(() => {
    signIn.mockReset();
    signOut.mockReset();
    useAuthMock.mockReturnValue({ signIn, signOut });
  });

  it('SignIn triggers signIn with the given options and forwards attributes', async () => {
    const wrapper = mount(SignIn, {
      props: { authenticatorHint: 'google' },
      attrs: { class: 'x' },
      slots: { default: 'Sign In' },
    });
    const button = wrapper.get('button');

    expect(button.classes()).toEqual(['x']);
    expect(button.attributes('type')).toBe('button');
    expect(button.text()).toBe('Sign In');

    await button.trigger('click');

    expect(signIn).toHaveBeenCalledWith(
      expect.objectContaining({ authenticatorHint: 'google' })
    );
  });

  it('SignIn forwards every sign-in option', async () => {
    const options: Required<SignInProps> = {
      authenticatorHint: 'google',
      maxAge: 60,
      loginHint: 'user@example.com',
      uiLocales: 'en-US',
      prompt: 'login',
      acrValues: ['urn:acr:mfa'],
      display: 'page',
      mode: 'popup',
      returnUrl: '/dashboard',
      scopes: 'openid profile',
      resource: 'https://api.example.com',
      audience: 'https://api.example.com',
      idTokenHint: 'id-token',
      appState: { from: 'test' },
    };
    const wrapper = mount(SignIn, { props: options });

    await wrapper.get('button').trigger('click');

    expect(signIn).toHaveBeenCalledWith(options);
  });

  it('forwards the native disabled attribute to the button', () => {
    const wrapper = mount(SignIn, { attrs: { disabled: true } });

    expect(wrapper.get('button').element.disabled).toBe(true);
  });

  it('calls a consumer click listener alongside the action', async () => {
    const onClick = vi.fn();
    const wrapper = mount(SignIn, { attrs: { onClick } });

    await wrapper.get('button').trigger('click');

    expect(onClick).toHaveBeenCalledTimes(1);
    expect(signIn).toHaveBeenCalledTimes(1);
  });

  it('renders a default label when no slot content is provided', () => {
    expect(mount(SignIn).text()).toBe('Sign In');
    expect(mount(SignUp).text()).toBe('Sign Up');
    expect(mount(SignOut).text()).toBe('Sign Out');
  });

  it('SignUp triggers signIn with signUp set to true', async () => {
    const wrapper = mount(SignUp, {
      props: { returnUrl: '/welcome' },
      slots: { default: 'Create account' },
    });

    await wrapper.get('button').trigger('click');

    expect(signIn).toHaveBeenCalledWith(
      expect.objectContaining({ signUp: true, returnUrl: '/welcome' })
    );
  });

  it('SignUp forwards every sign-up option', async () => {
    const options: Required<SignUpProps> = {
      maxAge: 60,
      uiLocales: 'en-US',
      acrValues: ['urn:acr:mfa'],
      display: 'page',
      mode: 'popup',
      returnUrl: '/welcome',
      scopes: 'openid profile',
      resource: 'https://api.example.com',
      audience: 'https://api.example.com',
      idTokenHint: 'id-token',
      appState: { from: 'test' },
    };
    const wrapper = mount(SignUp, { props: options });

    await wrapper.get('button').trigger('click');

    expect(signIn).toHaveBeenCalledWith({ ...options, signUp: true });
  });

  it('SignOut triggers signOut with the given options', async () => {
    const options: Required<SignOutProps> = {
      idTokenHint: 'id-token',
      postLogoutRedirectUri: 'https://app.example.com/bye',
      mode: 'popup',
      federatedSignOut: true,
      returnUrl: '/bye',
    };
    const wrapper = mount(SignOut, {
      props: options,
      slots: { default: 'Sign Out' },
    });

    await wrapper.get('button').trigger('click');

    expect(signOut).toHaveBeenCalledWith(options);
  });

  it('SignOut leaves federatedSignOut unset so the client default applies', async () => {
    const wrapper = mount(SignOut);

    await wrapper.get('button').trigger('click');

    expect(signOut).toHaveBeenCalledWith(
      expect.objectContaining({ federatedSignOut: undefined })
    );
  });

  it('SignOut treats a bare federated-sign-out attribute as true', async () => {
    const wrapper = mount(
      defineComponent({
        components: { SignOut },
        template: '<SignOut federated-sign-out>Log out</SignOut>',
      })
    );

    await wrapper.get('button').trigger('click');

    expect(signOut).toHaveBeenCalledWith(
      expect.objectContaining({ federatedSignOut: true })
    );
  });
});
