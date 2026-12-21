---
'@monocloud/auth-nextjs': patch
---

- `params` and `searchParams` are now typed as a value or a Promise in `AppRouterPageHandler`, `ProtectedAppServerComponentProps`, and the `onAccessDenied` and `onGroupAccessDenied` callbacks of the App Router `protectPage()`. Next.js 15 and 16 pass them as Promises.
- The Pages Router `protectPage()` return type now names the group access-denied prop `groupAccessDenied`, the prop that is set at runtime, instead of `accessDenied`.
