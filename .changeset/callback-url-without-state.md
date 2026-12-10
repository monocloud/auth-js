---
'@monocloud/auth-web-js': patch
---

- `processCallback()` now completes a redirect callback only when the current URL is that flow's callback URL and carries a `state` parameter. Coming back to the callback URL without one (Back, a bookmark, a typed URL, a duplicated tab) no longer rejects with "Sign in callback states mismatch" or "Sign out states mismatch". It resolves and keeps the pending state, so the real callback can still complete in that tab.
