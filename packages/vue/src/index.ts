export { createMonoCloud } from './create-monocloud';
export { useAuth } from './use-auth';
export { useClient } from './use-client';
export { routeGuard } from './route-guard';

export {
  Protected,
  type ProtectedComponentProps,
  type ProtectedSlots,
} from './components/protected';
export {
  ProcessCallback,
  type ProcessCallbackSlots,
} from './components/process-callback';
export { SignIn, type SignInProps } from './components/signin';
export { SignUp, type SignUpProps } from './components/signup';
export { SignOut, type SignOutProps } from './components/signout';

export type {
  AuthState,
  GroupOptions,
  MonoCloudAuth,
  MonoCloudPlugin,
  MonoCloudPluginOptions,
  RouteGuardOptions,
} from './types';

export {
  MonoCloudWebJSClient,
  LocalStorage,
  MemoryStorage,
  SessionStorage,
  MonoCloudAuthBaseError,
  MonoCloudJsError,
  MonoCloudOPError,
  MonoCloudValidationError,
  MonoCloudTokenError,
  MonoCloudHttpError,
} from '@monocloud/auth-web-js';

export type {
  MonoCloudWebJSClientOptions,
  IStorage,
  Indicator,
  DefaultAuthParams,
  AuthorizationParams,
  Jwk,
  SignInOptions,
  SignInSilentOptions,
  SignOutOptions,
  RefreshOptions,
  RefreshGrantOptions,
  GetTokensOptions,
  MonoCloudSession,
  MonoCloudTokens,
  AccessToken,
  MonoCloudUser,
  UserinfoResponse,
  IdTokenClaims,
  Address,
  CallbackState,
  ApplicationState,
  PostCallback,
  OnSessionCreating,
  InteractionMode,
  Authenticators,
  ClientAuthMethod,
  Prompt,
  DisplayOptions,
  ResponseTypes,
  ResponseModes,
  CodeChallengeMethod,
  SecurityAlgorithms,
  Group,
} from '@monocloud/auth-web-js';
