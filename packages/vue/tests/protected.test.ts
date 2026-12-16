/* eslint-disable import/no-extraneous-dependencies */
import type { MonoCloudUser } from '@monocloud/auth-web-js';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { h, nextTick, shallowRef, type ShallowRef } from 'vue';
import { Protected } from '../src/components/protected';

const { useAuthMock } = vi.hoisted(() => ({ useAuthMock: vi.fn() }));

vi.mock('../src/use-auth', () => ({ useAuth: useAuthMock }));

interface MockState {
  isLoading: ShallowRef<boolean>;
  isAuthenticated: ShallowRef<boolean>;
  user: ShallowRef<MonoCloudUser | undefined>;
  error: ShallowRef<Error | undefined>;
}

const user = (claims: Record<string, unknown> = {}): MonoCloudUser =>
  ({ sub: 'user-1', email: 'user@example.com', ...claims }) as MonoCloudUser;

const mockState = (state: {
  isLoading?: boolean;
  isAuthenticated?: boolean;
  user?: MonoCloudUser;
  error?: Error;
}): MockState => {
  const refs: MockState = {
    isLoading: shallowRef(state.isLoading ?? false),
    isAuthenticated: shallowRef(state.isAuthenticated ?? false),
    user: shallowRef(state.user),
    error: shallowRef(state.error),
  };
  useAuthMock.mockReturnValue(refs);
  return refs;
};

const authedAs = (claims: Record<string, unknown> = {}): MockState =>
  mockState({ isAuthenticated: true, user: user(claims) });

const slots = {
  default: (): string => 'secret',
  fallback: (): string => 'fallback',
};

describe('Protected', () => {
  beforeEach(() => useAuthMock.mockReset());

  it('renders nothing while loading', () => {
    mockState({ isLoading: true });

    const wrapper = mount(Protected, { slots });

    expect(wrapper.text()).toBe('');
  });

  it('renders the content for an authenticated user even when there is an error', () => {
    mockState({
      isAuthenticated: true,
      user: user(),
      error: new Error('Window closed by user'),
    });

    const wrapper = mount(Protected, { slots });

    expect(wrapper.text()).toBe('secret');
  });

  it('renders the fallback when unauthenticated', () => {
    mockState({});

    const wrapper = mount(Protected, { slots });

    expect(wrapper.text()).toBe('fallback');
  });

  it('renders the fallback when authenticated but the user is missing', () => {
    mockState({ isAuthenticated: true });

    const wrapper = mount(Protected, { slots });

    expect(wrapper.text()).toBe('fallback');
  });

  it('renders nothing when unauthenticated and no fallback is provided', () => {
    mockState({});

    const wrapper = mount(Protected, { slots: { default: slots.default } });

    expect(wrapper.text()).toBe('');
  });

  it('renders the content when authenticated with no group requirement', () => {
    authedAs();

    const wrapper = mount(Protected, { slots });

    expect(wrapper.text()).toBe('secret');
  });

  it('renders the content when the user is in any of the required groups', () => {
    authedAs({ groups: ['admin'] });

    const wrapper = mount(Protected, {
      props: { groups: ['admin', 'billing'] },
      slots,
    });

    expect(wrapper.text()).toBe('secret');
  });

  it('renders the group-access-denied slot with the user when the group does not match', () => {
    authedAs({ groups: ['member'] });

    const wrapper = mount(Protected, {
      props: { groups: ['admin'] },
      slots: {
        ...slots,
        'group-access-denied': ({ user: u }: { user: MonoCloudUser }) =>
          h('span', `denied:${u.sub}`),
      },
    });

    expect(wrapper.text()).toBe('denied:user-1');
  });

  it('renders nothing when the group does not match and no group-access-denied slot is provided', () => {
    authedAs({ groups: ['member'] });

    const wrapper = mount(Protected, { props: { groups: ['admin'] }, slots });

    expect(wrapper.text()).toBe('');
  });

  it('requires all groups when matchAllGroups is set', async () => {
    const state = authedAs({ groups: ['admin'] });

    const wrapper = mount(Protected, {
      props: { groups: ['admin', 'billing'], matchAllGroups: true },
      slots,
    });

    expect(wrapper.text()).toBe('');

    state.user.value = user({ groups: ['admin', 'billing'] });
    await nextTick();

    expect(wrapper.text()).toBe('secret');
  });

  it('supports a custom groups claim', () => {
    authedAs({ roles: ['admin'] });

    const wrapper = mount(Protected, {
      props: { groups: ['admin'], groupsClaim: 'roles' },
      slots,
    });

    expect(wrapper.text()).toBe('secret');
  });

  it('re-renders when the authentication state changes', async () => {
    const state = mockState({ isLoading: true });

    const wrapper = mount(Protected, { slots });
    expect(wrapper.text()).toBe('');

    state.isLoading.value = false;
    await nextTick();
    expect(wrapper.text()).toBe('fallback');

    state.user.value = user();
    state.isAuthenticated.value = true;
    await nextTick();
    expect(wrapper.text()).toBe('secret');
  });
});
