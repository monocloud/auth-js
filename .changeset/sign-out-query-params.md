---
'@monocloud/auth-node-core': patch
'@monocloud/auth-nextjs': patch
---

- The `post_logout_url` and `federated` sign-out query parameters are now read even when `allowQueryParamOverrides` is `false`, so `<SignOut>` options work with the option off. `id_token_hint` still requires the option.
- A `post_logout_url` from the query is followed directly (no session, or federated sign-out disabled) only when it is on the same origin as `appUrl`. Otherwise the user is redirected to `appUrl`.
