# go-auth

Mountable authentication handlers for Go APIs. JWT access tokens, bcrypt password hashing, refresh token rotation, and middleware — ready to plug into any `net/http` router.

## Features

- **User registration** with email, password, and display name
- **Login** with bcrypt password verification
- **JWT access tokens** (short-lived, configurable TTL)
- **Refresh token rotation** (long-lived, single-use, hashed in DB)
- **Logout** via refresh token revocation
- **Auth middleware** extracts and validates JWT from `Authorization: Bearer` header, or from the access cookie in cookie mode
- **Cookie mode** keeps both tokens in httpOnly cookies for browser apps served from the same origin as the API
- **Optional registration route**: set `DisableRegister` to leave `/auth/register` unmounted
- Anti-enumeration: login returns the same error for an unknown email and a wrong password, and runs the same bcrypt comparison for both, so the response time doesn't tell them apart
- No database dependency — you provide the storage via interfaces

## Install

```bash
go get github.com/larrypalm/go-auth
```

## Usage

### 1. Implement the storage interfaces

go-auth needs two interfaces: `UserStore` and `TokenStore`. You implement them with your database of choice.

```go
type UserStore interface {
    CreateUser(ctx context.Context, email, passwordHash, name string) (goauth.User, error)
    GetUserByEmail(ctx context.Context, email string) (goauth.User, error)
    GetUserByID(ctx context.Context, id string) (goauth.User, error)
}

type TokenStore interface {
    SaveRefreshToken(ctx context.Context, token goauth.RefreshToken) error
    GetRefreshToken(ctx context.Context, tokenHash string) (goauth.RefreshToken, error)
    RevokeRefreshToken(ctx context.Context, tokenHash string) error
    // Revokes the token only if it is still active, in one atomic step.
    // Returns goauth.ErrTokenRevoked when no active token matched.
    ConsumeRefreshToken(ctx context.Context, tokenHash string) error
}
```

`/auth/refresh` calls `ConsumeRefreshToken`, so of two refreshes with the same token at the same moment, only one gets a new token pair. The check and the revoke must happen in one step. A read followed by a write lets both requests through. In SQL:

```sql
UPDATE refresh_tokens SET revoked_at = now()
WHERE token_hash = $1 AND revoked_at IS NULL;
-- no rows affected: return goauth.ErrTokenRevoked
```

**Upgrading to v0.3.0.** `TokenStore` has the new method `ConsumeRefreshToken`, so a store written for v0.2.0 no longer compiles until it adds one. Logout still calls `RevokeRefreshToken`.

Return `goauth.ErrEmailTaken`, `goauth.ErrUserNotFound`, `goauth.ErrTokenNotFound`, or `goauth.ErrTokenRevoked` from your store implementations so go-auth can map them to the correct HTTP status codes. `ConsumeRefreshToken` returns `goauth.ErrTokenRevoked` for a token that is already revoked, and refresh answers 401 `token_revoked`. Any error go-auth doesn't know becomes a 500.

### 2. Create and mount

```go
package main

import (
    "net/http"
    "time"

    goauth "github.com/larrypalm/go-auth"
)

func main() {
    auth := goauth.New(goauth.Config{
        UserStore:  myUserStore,     // your UserStore implementation
        TokenStore: myTokenStore,    // your TokenStore implementation
        JWTSecret:  "your-secret",   // use a strong secret, load from env
        AccessTTL:  15 * time.Minute,
        RefreshTTL: 30 * 24 * time.Hour,
    })

    router := http.NewServeMux()

    // Mount auth routes (public)
    router.Handle("/auth/", auth.Routes())

    // Protect your own routes with the middleware
    router.Handle("GET /households", auth.Middleware(http.HandlerFunc(listHouseholds)))

    http.ListenAndServe(":8080", router)
}

func listHouseholds(w http.ResponseWriter, r *http.Request) {
    user, ok := goauth.UserFromContext(r.Context())
    if !ok {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    // user.ID and user.Email are available
    _ = user
}
```

### 3. Cookie mode for browser apps

A single-page app served from the same origin as the API can keep both tokens in httpOnly cookies, where page scripts can't read them.

```go
auth := goauth.New(goauth.Config{
    UserStore:       myUserStore,
    TokenStore:      myTokenStore,
    JWTSecret:       "your-secret",
    AccessTTL:       15 * time.Minute,
    RefreshTTL:      30 * 24 * time.Hour,
    CookieMode:      true,
    DisableRegister: true, // optional, for apps that create users another way
})
```

In cookie mode:

- Register, login, refresh, email verification and OAuth set two cookies and return only `{"user": ...}`. Both cookies are HttpOnly, Secure and SameSite=Lax. `goauth_access` has path `/` and lives for `AccessTTL`. `goauth_refresh` has path `/auth` and lives for `RefreshTTL`, so the browser sends it only to `/auth/refresh` and `/auth/logout`.
- `/auth/refresh` and `/auth/logout` read the refresh token from the cookie and need no request body. Logout always clears both cookies.
- `Middleware` reads the access cookie when the request has no `Authorization` header. A request with the header works as in bearer mode.
- A native app can share the API with the browser app. It sends `X-Auth-Mode: token` (the `TokenModeHeader` constant) on register, login, refresh, logout, email verification and OAuth, and that request works as in bearer mode: the tokens come back in the body, refresh and logout read `refresh_token` from the body, and no cookie is set, read or cleared. It then calls the API with `Authorization: Bearer`. Refresh with the header ignores the refresh cookie, so a page script can't turn the cookie into a token it can read.
- The auth routes reject unsafe requests from other origins with `403 cross_origin`, and so does `Middleware` when the token came from the cookie. go-auth uses `http.CrossOriginProtection`, which checks the `Sec-Fetch-Site` and `Origin` headers. It also blocks requests from sibling subdomains, which SameSite=Lax lets through. GET, HEAD and OPTIONS always pass, so keep them free of side effects.

| Field | Default | Purpose |
|-------|---------|---------|
| `AccessCookieName` | `goauth_access` | Name of the access cookie |
| `RefreshCookieName` | `goauth_refresh` | Name of the refresh cookie. Browsers reject a `__Host-` cookie unless its path is `/`, so a `__Host-` name also needs `RefreshCookiePath: "/"`. A `__Secure-` name works with any path |
| `RefreshCookiePath` | `/auth` | Change it if you mount the routes under a prefix, for example `/api/auth` with `http.StripPrefix` |
| `InsecureCookies` | `false` | Leaves Secure off for local development over plain http. Safari rejects Secure cookies from `http://localhost`, while Chrome and Firefox accept them. Browsers also reject `__Host-` and `__Secure-` names without Secure. Never set it in production. |

### 4. Faster tests

go-auth hashes passwords with bcrypt cost 12. Every user a test registers and every login attempt pays for one full hash, which adds up, and more so under `go test -race`. Call `UseMinPasswordCostForTests` in your tests to switch to `bcrypt.MinCost`:

```go
func TestMain(m *testing.M) {
    goauth.UseMinPasswordCostForTests()
    os.Exit(m.Run())
}
```

It changes `HashPassword` and the hash that login compares against for an unknown email, so an unknown email still takes as long as a wrong password. It's safe to call at any time, also after `New` and while other tests run. It can't be turned off. Hashes made at either cost still verify, because bcrypt reads the cost from the hash.

### 5. Password reset

go-auth mounts the password reset endpoints when `Config` has a `ResetTokenStore` and a `PasswordResetSender`:

```go
type ResetTokenStore interface {
    CreateResetToken(ctx context.Context, token goauth.ResetToken) error
    GetResetToken(ctx context.Context, tokenHash string) (goauth.ResetToken, error)
    // Marks the token only if it is still unused, in one atomic step.
    // Returns goauth.ErrResetTokenUsed when no unused token matched.
    MarkResetTokenUsed(ctx context.Context, tokenHash string) error
    HasRecentResetToken(ctx context.Context, userID uuid.UUID, window time.Duration) (bool, error)
}

type PasswordResetSender interface {
    SendPasswordReset(ctx context.Context, email string, token string) error
}
```

`GetResetToken` returns `goauth.ErrResetTokenNotFound` when there is no such token. `MarkResetTokenUsed` is what makes a link work once, also for two requests at the same moment. In SQL:

```sql
UPDATE reset_tokens SET used_at = now()
WHERE token_hash = $1 AND used_at IS NULL;
-- no rows affected: return goauth.ErrResetTokenUsed
```

A store written for v0.5.1 or earlier still compiles, so check that its `MarkResetTokenUsed` has the `used_at IS NULL` condition. Confirm spends the token before it saves the password. If the save fails, the person has to ask for a new link.

Let your `UpdatePassword` revoke the user's refresh tokens in the same transaction. Confirm calls `RevokeAllRefreshTokens` after it, but a refresh between the two steps can keep its session, and a failure there leaves every session as it was. Login and refresh load the user again after they save a new refresh token, and answer 401 if the password has changed.

`/auth/password-reset/request` gives the same answer for every address, and it answers before it looks the address up. Neither the answer nor its timing tells whether the address has an account. The lookup and the email run in the background, with a context that outlives the request and ends after 30 seconds. go-auth logs an error or a panic there with the standard `log` package and removes email addresses and tokens from the text.

Call `Wait` after `http.Server.Shutdown`, so the app doesn't exit before the last email is sent. In tests, call it before you check what was sent.

```go
server.Shutdown(ctx)
auth.Wait()
```

Set `ResetUnknownEmail` if you want to email a person who asks for a link to an address without an account. It runs in the background when `GetUserByEmail` returns `goauth.ErrUserNotFound`. go-auth applies no cooldown to it, so limit how often you email an address.

```go
ResetUnknownEmail: func(ctx context.Context, email string) error {
    return sendNoAccountEmail(ctx, email)
},
```

Call `/auth/password-reset/check` when a person opens the link. It answers with the account's email if the token still works, and 410 if it doesn't, so a person with a dead link finds out before they type a password. It doesn't use up the token.

Send the token in the JSON body of `check` and `confirm`. Never put it in a URL sent to the API, because servers and proxies write URLs to their logs.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/auth/register` | Create user, returns token pair. Not mounted when `DisableRegister` is set |
| POST | `/auth/login` | Authenticate, returns token pair |
| POST | `/auth/refresh` | Exchange refresh token for new pair. Reads the refresh cookie in cookie mode |
| POST | `/auth/logout` | Revoke refresh token. Also clears both cookies in cookie mode |
| POST | `/auth/password-reset/request` | Email a reset link. Gives the same answer for every address |
| POST | `/auth/password-reset/check` | Tell whether a reset token still works, and for which email. Doesn't use up the token |
| POST | `/auth/password-reset/confirm` | Set a new password with the token from the link. Revokes all refresh tokens |

## Error format

All errors return a consistent JSON structure:

```json
{
  "error": {
    "code": "email_taken",
    "message": "A user with this email already exists"
  }
}
```

## License

MIT
