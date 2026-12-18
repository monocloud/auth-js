---
'@monocloud/auth-node-core': patch
'@monocloud/auth-nextjs': patch
---

Validate the `post_logout_url` query parameter on sign-out. When the SDK redirects directly (no active session, or federated sign-out disabled), only URLs on the same origin as `appUrl` are followed; otherwise the user is redirected to `appUrl`.
