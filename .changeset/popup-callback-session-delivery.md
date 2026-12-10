---
'@monocloud/auth-web-js': patch
---

- In popups and silent sign-in iframes, `processCallback()` now settles only after `onSessionChange()` listeners have received their first value, as it already did in the main window.
