<div align="center">
  <a href="https://www.monocloud.com?utm_source=github&utm_medium=auth_js" target="_blank" rel="noopener noreferrer">
    <picture>
      <img src="https://raw.githubusercontent.com/monocloud/auth-js/refs/heads/main/packages/vue/banner.svg" alt="MonoCloud Banner">
    </picture>
  </a>
  <div align="right">
    <a href="https://www.npmjs.com/package/@monocloud/auth-vue" target="_blank">
      <img src="https://img.shields.io/npm/v/@monocloud/auth-vue" alt="NPM" />
    </a>
    <a href="https://opensource.org/licenses/MIT">
      <img src="https://img.shields.io/:license-MIT-blue.svg?style=flat" alt="License: MIT" />
    </a>
    <a href="https://github.com/monocloud/auth-js/actions/workflows/build.yml">
      <img src="https://github.com/monocloud/auth-js/actions/workflows/build.yml/badge.svg" alt="Build Status" />
    </a>
  </div>
</div>

## Introduction

**MonoCloud Vue Authentication SDK – secure authentication for Vue single-page applications.**

[MonoCloud](https://www.monocloud.com?utm_source=github&utm_medium=auth_js) is a modern, developer-friendly Identity & Access Management platform.

This SDK provides **Vue-friendly authentication** for single-page applications. It implements **OAuth 2.0 / OpenID Connect** with **PKCE**, and surfaces authentication state, sign-in and sign-out flows, and route protection through a Vue plugin, composables, components, and a `vue-router` navigation guard.

> This package builds on **`@monocloud/auth-web-js`** and adds a Vue-specific plugin, composables, components, and route guard.

## 📘 Documentation

- **Documentation:** [https://www.monocloud.com/docs](https://www.monocloud.com/docs?utm_source=github&utm_medium=auth_js)
- **Quickstart:** [https://www.monocloud.com/docs/quickstarts/vue](https://www.monocloud.com/docs/quickstarts/vue?utm_source=github&utm_medium=auth_js)
- **SDK Reference:** [https://www.monocloud.com/docs/sdks/vue](https://www.monocloud.com/docs/sdks/vue?utm_source=github&utm_medium=auth_js)
- **API Reference:** [https://monocloud.github.io/auth-js](https://monocloud.github.io/auth-js?utm_source=github&utm_medium=auth_js)

## Supported Platforms

- **Vue** `^3.5.0`
- **vue-router** `^4.2.0` or `^5.0.0` (optional - needed for `routeGuard()` and router navigation after sign-in)
- **Modern Browsers** (Chrome, Edge, Firefox, Safari)

## 🚀 Getting Started

### Requirements

- A **MonoCloud Tenant**
- A **Client** configured as a Single Page Application (SPA)
- The application's URL registered in **Callback URLs**, **Sign-out URLs** and **Cross Origin URLs**

## 📦 Installation

```bash
npm install @monocloud/auth-vue
```

### Install the Plugin

Install the plugin with `app.use()`.

```ts
import { createApp } from 'vue';
import { createMonoCloud } from '@monocloud/auth-vue';
import App from './App.vue';

createApp(App)
  .use(
    createMonoCloud({
      tenantDomain: 'https://<your-tenant-domain>',
      clientId: '<your-client-id>',
    })
  )
  .mount('#app');
```

By default the plugin automatically processes the OIDC callback when it is installed. When the app uses `vue-router`, the plugin returns to the requested page after sign-in without reloading the application.

### Access the Authentication State

```vue
<script setup lang="ts">
import { useAuth } from '@monocloud/auth-vue';

const { isLoading, isAuthenticated, user } = useAuth();
</script>

<template>
  <p v-if="isLoading">Loading…</p>
  <p v-else-if="!isAuthenticated">Not signed in</p>
  <p v-else>Welcome, {{ user?.email }}</p>
</template>
```

`useAuth()` also exposes the actions `signIn`, `signOut`, `processCallback`, `signInSilent`, `refreshSession`, `refetchUserInfo`, and `getTokens`. For lower-level operations use the `useClient()` composable to access the underlying `MonoCloudWebJSClient` client. Options API components can use `this.$monoCloud`.

### Sign-in, Sign-up and Sign-out

```vue
<script setup lang="ts">
import { SignIn, SignUp, SignOut } from '@monocloud/auth-vue';
</script>

<template>
  <SignIn>Sign In</SignIn>
  <SignUp>Sign Up</SignUp>
  <SignOut>Sign Out</SignOut>
</template>
```

### Protect Content

```vue
<script setup lang="ts">
import { Protected } from '@monocloud/auth-vue';
</script>

<template>
  <Protected>
    <SecretContent />
    <template #fallback>Sign in to view this.</template>
  </Protected>
</template>
```

> `<Protected>` only affects what is rendered on the client. Always enforce authorization on your APIs as well.

### Protect Routes

```ts
import { createRouter, createWebHistory } from 'vue-router';
import { routeGuard } from '@monocloud/auth-vue';
import Home from './views/Home.vue';
import Dashboard from './views/Dashboard.vue';
import Admin from './views/Admin.vue';

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: Home },
    { path: '/dashboard', component: Dashboard, beforeEnter: routeGuard() },
    {
      path: '/admin',
      component: Admin,
      beforeEnter: routeGuard({ groups: ['admin'], onAccessDenied: '/' }),
    },
  ],
});
```

Unauthenticated users are sent to sign in and brought back to the route they requested.

## When should I use `@monocloud/auth-vue`?

Use **`@monocloud/auth-vue`** if you are building a **Vue single-page application** and want a secure authentication solution with minimal configuration.

This package is a good fit if you:

- Are building a **Vue 3 SPA** (Vite and similar)
- Want **authentication state and sign-in / sign-out actions** available in any component through composables
- Need to **conditionally render or gate UI** based on the user's authentication status and group membership
- Want to **protect routes with `vue-router`** and send users to sign in and back
- Want **OIDC redirect callbacks handled for you**, with optional handling on a dedicated callback route
- Prefer **framework-native ergonomics** without managing the OAuth / OpenID Connect flow yourself

`@monocloud/auth-vue` builds on top of **`@monocloud/auth-web-js`**, reusing the same browser implementation (PKCE, redirects, popups, silent refresh, and cross-tab coordination) while providing Vue-specific ergonomics.

## 🤝 Contributing & Support

### Issues & Feedback

- Use **GitHub Issues** for bug reports and feature requests.
- For tenant or account-specific help, contact MonoCloud Support through your dashboard.

### Security

Do **not** report security issues publicly. Please follow the contact instructions at: [https://www.monocloud.com/contact](https://www.monocloud.com/contact?utm_source=github&utm_medium=auth_js)

## 📄 License

Licensed under the **MIT License**. See the included [`LICENSE`](https://github.com/monocloud/auth-js/blob/main/LICENSE) file.
