---
'@monocloud/auth-web-js': patch
---

- When a redirect callback fails and no custom `postCallback` is configured, the response parameters are now removed from the URL before `processCallback()` rejects. A custom `postCallback` is still not called after a failure.
