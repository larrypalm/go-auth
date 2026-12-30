package goauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func postReset(a *Auth, action, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/auth/password-reset/"+action, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.Routes().ServeHTTP(rec, req)
	return rec
}

// saveResetToken stores a usable reset token for the user and returns the raw token.
func saveResetToken(t *testing.T, store ResetTokenStore, user User) string {
	t.Helper()
	raw, hash, err := generateRefreshToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	err = store.CreateResetToken(context.Background(), ResetToken{
		TokenHash: hash,
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("save reset token: %v", err)
	}
	return raw
}

// raceResetTokenStore holds each GetResetToken result until two requests have read the token,
// so both find it unused before either one marks it.
type raceResetTokenStore struct {
	*memoryResetTokenStore
	mu    sync.Mutex
	calls int
	both  chan struct{}
}

func (s *raceResetTokenStore) GetResetToken(ctx context.Context, tokenHash string) (ResetToken, error) {
	token, err := s.memoryResetTokenStore.GetResetToken(ctx, tokenHash)

	s.mu.Lock()
	s.calls++
	if s.calls == 2 {
		close(s.both)
	}
	s.mu.Unlock()

	select {
	case <-s.both:
	case <-time.After(5 * time.Second):
	}
	return token, err
}

func TestPasswordResetConfirm_SameTokenTwiceAtOnceSavesOnePassword(t *testing.T) {
	useMinPasswordCost(t)
	a, _, _, resetStore, _ := newTestAuthWithReset()
	a.config.ResetTokenStore = &raceResetTokenStore{memoryResetTokenStore: resetStore, both: make(chan struct{})}
	user := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry").User
	token := saveResetToken(t, resetStore, user)

	passwords := []string{"first-new-password", "second-new-password"}
	recs := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	for i := range recs {
		wg.Go(func() { recs[i] = postReset(a, "confirm", `{"token":"`+token+`","password":"`+passwords[i]+`"}`) })
	}
	wg.Wait()

	winner := 0
	if recs[1].Code == http.StatusOK {
		winner = 1
	}
	loser := 1 - winner
	if recs[winner].Code != http.StatusOK || recs[loser].Code != http.StatusGone || errorCode(recs[loser]) != "token_used" {
		t.Fatalf("expected one 200 and one 410 token_used, got %d %s and %d %s",
			recs[0].Code, recs[0].Body.String(), recs[1].Code, recs[1].Body.String())
	}
	if rec := login(a, "larry@example.com", passwords[winner]); rec.Code != http.StatusOK {
		t.Errorf("login with the winner's password: expected 200, got %d", rec.Code)
	}
	if rec := login(a, "larry@example.com", passwords[loser]); rec.Code != http.StatusUnauthorized {
		t.Errorf("login with the loser's password: expected 401, got %d", rec.Code)
	}
}

// markErrResetTokenStore fails every mark, as when another confirm spent the token
// between this one's read and its mark.
type markErrResetTokenStore struct {
	*memoryResetTokenStore
	err error
}

func (s *markErrResetTokenStore) MarkResetTokenUsed(ctx context.Context, tokenHash string) error {
	return s.err
}

func TestPasswordResetConfirm_KeepsThePasswordWhenTheTokenCannotBeSpent(t *testing.T) {
	useMinPasswordCost(t)

	tests := []struct {
		name string
		err  error
		code int
		want string
	}{
		{"spent by another confirm", ErrResetTokenUsed, http.StatusGone, "token_used"},
		{"deleted", ErrResetTokenNotFound, http.StatusGone, "invalid_token"},
		{"failing store", errors.New("connection refused"), http.StatusInternalServerError, "internal"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, _, _, resetStore, _ := newTestAuthWithReset()
			a.config.ResetTokenStore = &markErrResetTokenStore{memoryResetTokenStore: resetStore, err: tt.err}
			regResp := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")
			token := saveResetToken(t, resetStore, regResp.User)

			rec := postReset(a, "confirm", `{"token":"`+token+`","password":"newstrongpassword456"}`)

			if rec.Code != tt.code || errorCode(rec) != tt.want {
				t.Errorf("expected %d %s, got %d: %s", tt.code, tt.want, rec.Code, rec.Body.String())
			}
			if rec := login(a, "larry@example.com", "strongpassword123"); rec.Code != http.StatusOK {
				t.Errorf("login with the old password: expected 200, got %d", rec.Code)
			}
			if rec := refresh(a, regResp.RefreshToken); rec.Code != http.StatusOK {
				t.Errorf("refresh with the old session: expected 200, got %d", rec.Code)
			}
		})
	}
}
