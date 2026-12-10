---
'@monocloud/auth-web-js': patch
---

- `signIn()` and `signOut()` now drop a `returnUrl` that can't be resolved against `appUrl`, with a console warning, instead of letting it fail an otherwise successful sign-in. The default `postCallback` also warns and skips such a `returnUrl` from a previously stored state.
