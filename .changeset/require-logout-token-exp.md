---
'@monocloud/auth-core': patch
'@monocloud/auth-node-core': patch
'@monocloud/auth-nextjs': patch
---

Back-channel logout tokens must now contain an `exp` claim. Added the optional `isLogoutTokenReplayed` option, which lets an application refuse a logout token (`jti`) it has already processed.
