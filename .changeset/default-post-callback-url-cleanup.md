---
'@monocloud/auth-web-js': patch
---

- The default `postCallback` now cleans up the URL only after a redirect callback, and removes only the OAuth/OIDC response parameters (`code`, `state`, `session_state`, `iss`, the error parameters and, in a hash, the implicit and hybrid token parameters). The rest of the query and hash, and `history.state`, are kept. After popup and silent sign-ins it leaves the URL alone. It also cleans up the URL when it ignores a cross-origin `returnUrl`, which previously left the response parameters in place.
- `@monocloud/auth-web-js/internal` now exports `defaultPostCallback`, `stripCallbackParams` and `CALLBACK_PARAMS`, so framework wrappers can reuse the default behaviour and the callback-URL cleanup.
