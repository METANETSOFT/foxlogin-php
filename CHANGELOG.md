# Changelog

## 0.3.1 — 2026-12-02

- `FoxLoginAdmin` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys throw `FoxLoginError` with code `invalid_api_key`. New
  `secretKey` option, same as `apiKey`.

## 0.3.0 — 2026-12-02

- **Breaking:** `signIn()`, `verifySignUp()`, `signInWithCode()` and `confirmPasswordReset()`
  now return `['status' => 'signed_in', 'user' => User]` or
  `['status' => 'mfa_required', 'mfaToken' => string]` instead of a `User` directly.
- Two-factor authentication: on `mfa_required` nothing is stored; call
  `verifyMfa(['mfaToken' => ..., 'code' => ...])` (`POST /v1/client/sign_in/mfa`) to finish the
  sign-in and store the session.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` client (sign-up with email code, passwordless sign-in and password
  reset, sign-in, rotating sessions, pluggable `SessionStorage`), `TokenVerifier::verifyToken()`
  (EdDSA/Ed25519 only, JWKS cache), `FoxLoginAdmin` management client.
