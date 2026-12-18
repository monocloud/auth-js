---
'@monocloud/auth-core': patch
'@monocloud/backend-node': patch
---

JWT access token validation now requires an `exp` claim and a `typ` header of `at+jwt` (or `application/at+jwt`), as described in RFC 9068. Tokens without an expiry, or with another `typ`, are rejected with a `MonoCloudTokenError`. Opaque tokens validated through introspection are unchanged.
