# AGENTS.md — `@monocloud/auth-vue`

Vue authentication SDK for **single-page applications** (Vue 3.5+). Surfaces auth state, sign-in/out flows, and route protection through a plugin, composables, a `vue-router` navigation guard, and components.

Consumer integration skill: **monocloud-auth-vue** (to be published to <https://github.com/monocloud/agent-skills> after the first release). Read [the root AGENTS.md](../../AGENTS.md) first.

## What lives here

- [src/create-monocloud.ts](src/create-monocloud.ts) — `createMonoCloud()`, the Vue plugin factory (one client per app)
- [src/monocloud-vue-client.ts](src/monocloud-vue-client.ts) — the internal reactive wrapper over `@monocloud/auth-web-js` (not exported)
- [src/use-auth.ts](src/use-auth.ts) / [src/use-client.ts](src/use-client.ts) — the `useAuth` / `useClient` composables
- [src/route-guard.ts](src/route-guard.ts) — `routeGuard()`, the vue-router navigation guard factory
- [src/post-callback.ts](src/post-callback.ts) — the default router-aware `postCallback` and the callback URL cleanup (internal)
- [src/components/](src/components/) — `<SignIn>`, `<SignUp>`, `<SignOut>`, `<Protected>`, `<ProcessCallback>`
- [src/context.ts](src/context.ts) — the provide/inject key and `injectClient()`
- [src/types.ts](src/types.ts) — the public types and the `$monoCloud` typing

Depends on `@monocloud/auth-web-js`. `vue` is a peer and `vue-router` an **optional** peer: only the route guard and the default `postCallback` use it, and the public typings never reference it. **Single `.` export.**

## Decisions

- **One client per app.** `createMonoCloud()` builds one wrapper around `MonoCloudWebJSClient`, provides it under an `InjectionKey` and sets the read-only `$monoCloud`. Unless `autoProcessCallback: false`, it calls `processCallback()` once without awaiting it.
- **State follows web-js's `onSessionChange()`.** The wrapper subscribes once and mirrors each notification into `shallowRef` state. It never reads storage, and needs no sequencing because web-js delivers in write order.
- **Two shapes of one state.** `useAuth()` returns refs, safe to destructure. `$monoCloud` is `readonly(auth)`, unwrapped.
- **Errors.** `signIn` and `signOut` never reject: the failure goes to `error`. `processCallback` rejects and sets `error` and `callbackFailed`. A session change or a successful `signIn` clears `error`.
- **`routeGuard()` uses `inject()`.** vue-router ≥ 4.2 runs guards inside `app.runWithContext()`, so `injectClient()` must run before any `await`. The guard is redirect-only, because browsers block popups from a guard.
- **vue-router types stay out of the public typings.** The guard is typed `(to: { path: string; fullPath: string }) => Promise<boolean | string>`, so apps without vue-router, or with a second copy, still type-check.
- **The default `postCallback` is router-aware.** It applies only when the app passes none, looks up `$router` at call time, and ignores a `returnUrl` on another origin.
- **Component props are tied to the web-js option types.** Each component is a function-signature `defineComponent` annotated `DefineSetupFnComponent<XProps>`, so TypeDoc shows a one-line type. Runtime props use `PropType<XProps['k']>` with `satisfies Record<keyof XProps, unknown>`, so drift fails `tsc`. Boolean props that defer to the client default use `default: undefined`. `<Protected>` keeps `matchAllGroups`; `routeGuard()` uses `matchAll`.

## Kept on purpose

Read the row before you remove or simplify anything here. Each piece of code fixed a review finding, and the test named in its row fails without it. Tests are in [tests/](tests/).

| Code | What it prevents | Test that pins it |
| --- | --- | --- |
| Loading stays on during `processCallback()`, even when a session arrives | The guard signing in before a failure is known | `keeps loading through session changes until the callback settles` |
| `processCallback()` never sets loading | `<ProcessCallback>` remounting forever | `mounts once inside a layout that hides it while loading` |
| `signIn` and `signOut` leave loading alone | The guard and `<Protected>` stalling while a popup is open | `allows an authenticated user while a popup sign-in is open` |
| Loading ends before `postCallback` runs | A deadlock when the `returnUrl` is guarded | `returns to the guarded route after a redirect callback without deadlocking` |
| `useAuth().processCallback` is the wrapper's method | The raw client call skipping error tracking, so the guard loops | `processes the callback with the same state tracking as the plugin` |
| Auto mode logs a failed callback | A blank guarded page and an empty console | `logs the error when processing the callback fails` |
| No sign-in on the first navigation after a failed callback | A redirect loop on a guarded callback route | `only skips the sign-in on the first navigation after a failed callback` |
| `isFirstNavigation()` compares `currentRoute` identity, ends when `isReady()` settles, and looks for the router again from the guard | Dead guarded links after a cancelled first navigation, or with a late router | `starts a sign-in on a guarded link after a cancelled first navigation`, `tracks the navigations of a router installed after the plugin` |
| The guard checks `callbackFailed`, not `error` | A closed popup disabling guarded links | `still starts a sign-in after an earlier sign-in failed` |
| An `onAccessDenied` equal to the guarded path counts as unset | An infinite redirect in production | `cancels instead of redirecting a failed callback route to itself` |
| One sign-in while a callback is processed | Two authorize requests after a sign-out lands on a guarded route | `starts one sign-in when a sign-out callback lands on a guarded route` |
| Callback parameters stripped from `returnUrl` only during a callback | A stale `state` in the return URL, without touching a route's own `state` | `keeps the route's own query parameters in the returnUrl outside a callback` |
| `isReady()` captured at install, and raced for a late router | A late `isReady()` parking the callback, then hijacking a navigation | `settles without waiting for another navigation when the first one was aborted`, `settles when a router installed after the plugin already aborted its first navigation` |
| Cleanup through `router.replace()`, then `replaceState()` | vue-router writing the parameters back into history | `keeps the callback parameters out of the history of later navigations` |
| The navigated-away check, with its `redirectedFrom` exception | Pulling the user back mid-exchange. Losing the `returnUrl` on a guard redirect | `stays where the user went while the callback was being processed`, `follows the returnUrl when a guard redirected the first navigation off the callback URL` |
| The move to `/` after a callback on the `callbackPath`, paths normalised | A user left on a dedicated callback route after sign-out | `treats callbackPath %s and signOutPath %s as the same route` |
| `replace` for redirect callbacks, `push` otherwise | Losing the page the user was on | `keeps the page the user was on in history after a popup sign-in` |
| A sign-out without an OAuth `state` is not a redirect callback | A local sign-out stripping the query and jumping to `/` | `stays on the current page after a local sign-out without a returnUrl` |
| Failed-callback cleanup runs without being awaited | `?error` left in the URL. A deadlock with the guard | `removes the callback parameters on failure without waiting for it` |
| A rejected navigation is swallowed in the default `postCallback` | A successful callback reported as failed | `resolves when the router rejects the navigation` |

## Handled in docs only, by design

- **Manual mode can leave `isLoading` stuck.** On a callback URL it stays `true` until `processCallback()` runs. The rule is stated once, on `autoProcessCallback`.
- **App code that navigates to a guarded route while `error` is set can loop.** The `routeGuard()` remarks warn against it.
- **A cancelled first navigation renders nothing.** The guard has no route of its own to fall back to, so the `onAccessDenied` docs say to use an unguarded route.

## Known limits

- A local or popup sign-out without a `returnUrl` leaves a guarded route on screen until the next navigation.
- A first navigation that failed before the plugin was installed leaves the captured `isReady()` promise waiting.
- A router installed late, whose last navigation went to a path with no route, counts as not yet navigated for one navigation.

## Rules specific to this package — it is a thin wrapper

- **Delegate everything to `@monocloud/auth-web-js`.** This package adds Vue ergonomics only. No reimplemented auth logic.
- **Keep to the established actions** (`signIn`, `signOut`, `processCallback`, `signInSilent`, `refreshSession`, `refetchUserInfo`, `getTokens`). Put new behaviour inside the existing method instead of adding one, on the internal wrapper too.
- **Throw `MonoCloudJsError`** from web‑js for misuse. Do not add a Vue-specific error class.
- **Import web‑js utils internally** (e.g. `isUserInGroup` from `@monocloud/auth-web-js/utils`) but **do not re-export** them.
- Components use `h()` render functions, not `.vue` SFCs, so the package builds with plain **tsdown**. Composables use `@category Composables`.
- **Public JSDoc describes normal behaviour, at the length the React and Next.js SDKs use.** Mention an edge case only when getting it wrong breaks the app (a hang or a redirect loop). Other edge cases belong in this file and in tests.
- Empty `interface X extends Y {}` props interfaces and `{}` type arguments take the repo's `// eslint-disable-next-line @typescript-eslint/no-empty-object-type` directive.
- A `packages/vue/**` override in [eslint.config.mjs](../../eslint.config.mjs) turns every `react-hooks/*` rule off.
- Example apps use Vite + vue-router SFCs and depend on the SDK via `file:../`. `example/` is not a workspace member.

## Build / test

`pnpm --filter @monocloud/auth-vue build` · `... test` (vitest + `happy-dom` + `@vue/test-utils`, Node 24). 100% coverage is enforced.

- `tests/setup.ts` mocks the web‑js client for every file. The mock's `onSessionChange` delivers `getSession()` unless `emit()`, which simulates a write, comes first.
- `tests/route-guard.test.ts` and `tests/post-callback.test.ts` also run against a real router.
- `tests/integration.test.ts` removes the mock with `vi.unmock()` and runs whole round trips against the real web‑js client, with `fetchBuilder` from `@monocloud/auth-test-utils` and a spied `location.assign`. It reads `state` and `nonce` from the redirect URL, so it touches no web‑js internals.
