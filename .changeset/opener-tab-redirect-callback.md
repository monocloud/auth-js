---
'@monocloud/auth-web-js': patch
---

- A tab opened with `window.open()` without `noopener`, or by `<a rel="opener">`, now completes its own redirect sign-in and sign-out instead of posting the callback to its opener. A window with an opener counts as a popup only when its URL doesn't match the redirect state stored in that tab.
