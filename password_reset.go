package goauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
)

// resetRequestTimeout limits the background work of one password reset request.
const resetRequestTimeout = 30 * time.Second

func (a *Auth) handlePasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid request body")
		return
	}

	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "Email is required")
		return
	}

	// Answer before looking anything up, so neither the answer nor its timing tells whether the
	// address has an account.
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "If an account with that email exists, a reset link has been sent.",
	})

	ctx := context.WithoutCancel(r.Context())
	a.background.Go(func() { a.runPasswordResetRequest(ctx, req.Email) })
}

// runPasswordResetRequest does the work behind an answered request and logs what went wrong.
// It recovers a panic, because net/http does that only on the request's own goroutine.
func (a *Auth) runPasswordResetRequest(ctx context.Context, email string) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("goauth: password reset request panicked: %s\n%s", redact(fmt.Sprint(v), email), debug.Stack())
		}
	}()

	ctx, cancel := context.WithTimeout(ctx, resetRequestTimeout)
	defer cancel()
	if err := a.sendPasswordReset(ctx, email); err != nil {
		log.Printf("goauth: password reset request failed: %s", redact(err.Error(), email))
	}
}

// sendPasswordReset emails a reset link to the user with this address, unless they got one within
// the cooldown. An address without a user goes to Config.ResetUnknownEmail.
func (a *Auth) sendPasswordReset(ctx context.Context, email string) error {
	user, err := a.config.UserStore.GetUserByEmail(ctx, email)
	if errors.Is(err, ErrUserNotFound) {
		if a.config.ResetUnknownEmail == nil {
			return nil
		}
		if err := a.config.ResetUnknownEmail(ctx, email); err != nil {
			return fmt.Errorf("unknown email callback: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up user: %w", err)
	}

	// Rate limit: check for recent unused token.
	recent, err := a.config.ResetTokenStore.HasRecentResetToken(ctx, user.ID, a.config.ResetCooldown)
	if err != nil {
		return fmt.Errorf("check cooldown for user %s: %w", user.ID, err)
	}
	if recent {
		return nil
	}

	// Generate token — same pattern as refresh tokens.
	raw, hash, err := generateRefreshToken()
	if err != nil {
		return fmt.Errorf("generate token for user %s: %w", user.ID, err)
	}

	// Store hashed token.
	err = a.config.ResetTokenStore.CreateResetToken(ctx, ResetToken{
		TokenHash: hash,
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(a.config.ResetTTL),
		CreatedAt: time.Now(),
	})
	if err != nil {
		return fmt.Errorf("save token for user %s: %w", user.ID, err)
	}

	// Send email with raw token.
	if err := a.config.PasswordResetSender.SendPasswordReset(ctx, user.Email, raw); err != nil {
		return fmt.Errorf("send email to user %s: %w", user.ID, err)
	}
	return nil
}

// emailOrToken matches an email address, also one escaped for a URL, and a token or its hash.
var emailOrToken = regexp.MustCompile(`[^\s"<>()=&?/:,;]+(?:@|%40)[^\s"<>()=&?/:,;]+|[0-9a-f]{64}`)

// redact takes the requested address, and any other address or token, out of an error's text before
// it's logged. A store's or a mail service's error often quotes the address it failed on, and the
// requested one can be anything a person typed, which many apps lowercase.
func redact(text, requested string) string {
	const redacted = "[redacted]"
	text = strings.NewReplacer(requested, redacted, strings.ToLower(requested), redacted).Replace(text)
	return emailOrToken.ReplaceAllString(text, redacted)
}

// handlePasswordResetCheck tells whether a reset token can still set a password, without spending it.
func (a *Auth) handlePasswordResetCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid request body")
		return
	}

	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "Token is required")
		return
	}

	stored, err := a.usableResetToken(r.Context(), req.Token)
	if err != nil {
		writeResetTokenError(w, err, "Failed to validate token")
		return
	}

	user, err := a.config.UserStore.GetUserByID(r.Context(), stored.UserID)
	if errors.Is(err, ErrUserNotFound) {
		err = ErrResetTokenNotFound
	}
	if err != nil {
		writeResetTokenError(w, err, "Failed to look up user")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"email": user.Email})
}

func (a *Auth) handlePasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid request body")
		return
	}

	if req.Token == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "Token and password are required")
		return
	}

	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "weak_password", "Password must be at least 8 characters")
		return
	}

	stored, err := a.usableResetToken(r.Context(), req.Token)
	if err != nil {
		writeResetTokenError(w, err, "Failed to validate token")
		return
	}

	// Hash new password.
	hash, err := HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "Failed to hash password")
		return
	}

	// A person whose connection drops from here on still gets the new password and loses the old
	// sessions. Stopping halfway would leave a spent token with one of them undone.
	ctx := context.WithoutCancel(r.Context())

	// Mark token as used before saving the password. Only the request whose mark succeeds saves
	// one, so two confirms at once with the same token set one password.
	if err := a.config.ResetTokenStore.MarkResetTokenUsed(ctx, hashToken(req.Token)); err != nil {
		writeResetTokenError(w, err, "Failed to mark token as used")
		return
	}

	// Update password.
	if err := a.config.UserStore.UpdatePassword(ctx, stored.UserID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "Failed to update password")
		return
	}

	// Revoke all refresh tokens for this user (force re-login on all devices).
	if err := a.config.TokenStore.RevokeAllRefreshTokens(ctx, stored.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "Failed to revoke sessions")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Password has been reset successfully.",
	})
}

// usableResetToken returns the stored token for a raw reset token that can still set a password.
// It returns ErrResetTokenNotFound, ErrResetTokenUsed or ErrResetTokenExpired for one that can't,
// and any other error when the store failed.
func (a *Auth) usableResetToken(ctx context.Context, raw string) (ResetToken, error) {
	stored, err := a.config.ResetTokenStore.GetResetToken(ctx, hashToken(raw))
	if err != nil {
		return ResetToken{}, err
	}
	if stored.UsedAt != nil {
		return ResetToken{}, ErrResetTokenUsed
	}
	if time.Now().After(stored.ExpiresAt) {
		return ResetToken{}, ErrResetTokenExpired
	}
	return stored, nil
}

// writeResetTokenError answers 410 when the token can't be used and 500 with internalMessage for
// any other error.
func writeResetTokenError(w http.ResponseWriter, err error, internalMessage string) {
	var code string
	switch {
	case errors.Is(err, ErrResetTokenNotFound):
		code = "invalid_token"
	case errors.Is(err, ErrResetTokenUsed):
		code = "token_used"
	case errors.Is(err, ErrResetTokenExpired):
		code = "token_expired"
	default:
		writeError(w, http.StatusInternalServerError, "internal", internalMessage)
		return
	}
	writeError(w, http.StatusGone, code, "Reset token is invalid, expired, or already used")
}
