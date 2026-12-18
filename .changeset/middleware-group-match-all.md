---
'@monocloud/auth-nextjs': patch
---

- `authMiddleware()` now applies the `matchAll` option when checking group membership for `protectedRoutes` entries that list `groups`. With `matchAll: true`, the user must belong to every listed group.
