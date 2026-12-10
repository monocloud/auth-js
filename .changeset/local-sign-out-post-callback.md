---
'@monocloud/auth-web-js': patch
---

- A local sign-out (`federatedSignOut: false`) now calls `postCallback` with `{ mode, signOut: true, returnUrl }` and no `state`, so `SignOutOptions.returnUrl` is no longer ignored. The default `postCallback` navigates to it.
