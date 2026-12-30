package goauth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

// beforeSaveTokenStore runs a function once, right before the next refresh token is saved.
type beforeSaveTokenStore struct {
	*memoryTokenStore
	beforeSave func()
}

func (s *beforeSaveTokenStore) SaveRefreshToken(ctx context.Context, token RefreshToken) error {
	if run := s.beforeSave; run != nil {
		s.beforeSave = nil
		run()
	}
	return s.memoryTokenStore.SaveRefreshToken(ctx, token)
}

func (s *beforeSaveTokenStore) usableTokens() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	usable := 0
	for _, token := range s.tokens {
		if token.RevokedAt == nil {
			usable++
		}
	}
	return usable
}

// emailOnlyHashStore returns the password hash from GetUserByEmail but not from GetUserByID.
type emailOnlyHashStore struct{ *memoryUserStore }

func (s emailOnlyHashStore) GetUserByID(ctx context.Context, id uuid.UUID) (User, error) {
	user, err := s.memoryUserStore.GetUserByID(ctx, id)
	user.PasswordHash = ""
	return user, err
}

func TestSession_StartedWhileThePasswordIsResetIsRefused(t *testing.T) {
	const oldPassword, newPassword = "strongpassword123", "newstrongpassword456"

	tests := []struct {
		name     string
		start    func(a *Auth, refreshToken string) (status int, code string)
		wantCode string
	}{
		{"login with the old password", func(a *Auth, _ string) (int, string) {
			rec := login(a, "larry@example.com", oldPassword)
			return rec.Code, errorCode(rec)
		}, "invalid_credentials"},
		{"refresh", func(a *Auth, refreshToken string) (int, string) {
			rec := refresh(a, refreshToken)
			return rec.Code, errorCode(rec)
		}, "token_revoked"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, users, tokens, resets, _ := newTestAuthWithReset()
			store := &beforeSaveTokenStore{memoryTokenStore: tokens}
			a.config.TokenStore = store
			session := registerUser(t, a, "larry@example.com", oldPassword, "Larry")
			raw := saveResetToken(t, resets, users.users[0])

			store.beforeSave = func() {
				rec := postReset(a, "confirm", `{"token":"`+raw+`","password":"`+newPassword+`"}`)
				if rec.Code != http.StatusOK {
					t.Errorf("confirm: expected 200, got %d: %s", rec.Code, rec.Body.String())
				}
			}
			status, code := tt.start(a, session.RefreshToken)
			if status != http.StatusUnauthorized || code != tt.wantCode {
				t.Errorf("expected 401 %s, got %d %s", tt.wantCode, status, code)
			}
			if usable := store.usableTokens(); usable != 0 {
				t.Errorf("expected no usable refresh token after the reset, got %d", usable)
			}
			if rec := login(a, "larry@example.com", newPassword); rec.Code != http.StatusOK {
				t.Errorf("login with the new password: expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSession_UserGoneOrStoreFailingBeforeItStarts(t *testing.T) {
	tests := []struct {
		name       string
		lookupErr  error
		wantStatus int
		wantCode   string
	}{
		{"user gone", ErrUserNotFound, http.StatusUnauthorized, "invalid_credentials"},
		{"store fails", context.DeadlineExceeded, http.StatusInternalServerError, "internal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, users, tokens := newTestAuth()
			registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")
			failing := &lookupErrUserStore{memoryUserStore: users}
			store := &beforeSaveTokenStore{memoryTokenStore: tokens, beforeSave: func() { failing.err = tt.lookupErr }}
			a.config.UserStore, a.config.TokenStore = failing, store

			rec := login(a, "larry@example.com", "strongpassword123")
			if rec.Code != tt.wantStatus || errorCode(rec) != tt.wantCode {
				t.Errorf("expected %d %s, got %d %s", tt.wantStatus, tt.wantCode, rec.Code, errorCode(rec))
			}
		})
	}
}

func TestSession_StoreThatReturnsTheHashOnlyByEmailStillWorks(t *testing.T) {
	a, users, _ := newTestAuth()
	a.config.UserStore = emailOnlyHashStore{users}
	session := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")

	if rec := login(a, "larry@example.com", "strongpassword123"); rec.Code != http.StatusOK {
		t.Errorf("login: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := refresh(a, session.RefreshToken); rec.Code != http.StatusOK {
		t.Errorf("refresh: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

// cancelOnMarkStore cancels the request while its reset token is marked as used, as when the
// person's connection drops there.
type cancelOnMarkStore struct {
	*memoryResetTokenStore
	cancel context.CancelFunc
}

func (s *cancelOnMarkStore) MarkResetTokenUsed(ctx context.Context, tokenHash string) error {
	s.cancel()
	return s.memoryResetTokenStore.MarkResetTokenUsed(ctx, tokenHash)
}

// ctxUserStore and ctxTokenStore fail once the context has ended, as a database does.
type ctxUserStore struct{ *memoryUserStore }

func (s ctxUserStore) UpdatePassword(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memoryUserStore.UpdatePassword(ctx, userID, passwordHash)
}

type ctxTokenStore struct{ *memoryTokenStore }

func (s ctxTokenStore) RevokeAllRefreshTokens(ctx context.Context, userID uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memoryTokenStore.RevokeAllRefreshTokens(ctx, userID)
}

func TestPasswordResetConfirm_FinishesWhenTheConnectionDropsAfterTheTokenIsSpent(t *testing.T) {
	useMinPasswordCost(t)
	a, users, tokens, resets, _ := newTestAuthWithReset()
	session := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")
	raw := saveResetToken(t, resets, session.User)

	ctx, cancel := context.WithCancel(context.Background())
	a.config.ResetTokenStore = &cancelOnMarkStore{memoryResetTokenStore: resets, cancel: cancel}
	a.config.UserStore, a.config.TokenStore = ctxUserStore{users}, ctxTokenStore{tokens}

	body := bytes.NewBufferString(`{"token":"` + raw + `","password":"newstrongpassword456"}`)
	req := httptest.NewRequest("POST", "/auth/password-reset/confirm", body).WithContext(ctx)
	a.Routes().ServeHTTP(httptest.NewRecorder(), req)

	if rec := login(a, "larry@example.com", "newstrongpassword456"); rec.Code != http.StatusOK {
		t.Errorf("login with the new password: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := refresh(a, session.RefreshToken); rec.Code != http.StatusUnauthorized {
		t.Errorf("refresh of the old session: expected 401, got %d", rec.Code)
	}
}
