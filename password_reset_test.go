package goauth

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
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

type senderFunc func(ctx context.Context, email, token string) error

func (f senderFunc) SendPasswordReset(ctx context.Context, email, token string) error {
	return f(ctx, email, token)
}

// errResetTokenStore fails the calls that have an error set.
type errResetTokenStore struct {
	*memoryResetTokenStore
	recentErr error
	createErr error
	getErr    error
	markErr   error
}

func (s *errResetTokenStore) GetResetToken(ctx context.Context, tokenHash string) (ResetToken, error) {
	if s.getErr != nil {
		return ResetToken{}, s.getErr
	}
	return s.memoryResetTokenStore.GetResetToken(ctx, tokenHash)
}

func (s *errResetTokenStore) HasRecentResetToken(ctx context.Context, userID uuid.UUID, window time.Duration) (bool, error) {
	if s.recentErr != nil {
		return false, s.recentErr
	}
	return s.memoryResetTokenStore.HasRecentResetToken(ctx, userID, window)
}

func (s *errResetTokenStore) CreateResetToken(ctx context.Context, token ResetToken) error {
	if s.createErr != nil {
		return s.createErr
	}
	return s.memoryResetTokenStore.CreateResetToken(ctx, token)
}

func (s *errResetTokenStore) MarkResetTokenUsed(ctx context.Context, tokenHash string) error {
	if s.markErr != nil {
		return s.markErr
	}
	return s.memoryResetTokenStore.MarkResetTokenUsed(ctx, tokenHash)
}

// captureLog sends the standard logger's output to a buffer until the test ends.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	saved := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(saved) })
	return &logs
}

func TestPasswordResetRequest_AnswersWhileTheSenderIsStillBlocked(t *testing.T) {
	useMinPasswordCost(t)
	a, _, _, _, _ := newTestAuthWithReset()
	registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")

	started, release := make(chan struct{}), make(chan struct{})
	var sent, hasDeadline bool
	var ctxErr error
	a.config.PasswordResetSender = senderFunc(func(ctx context.Context, email, token string) error {
		close(started)
		<-release
		ctxErr = ctx.Err()
		_, hasDeadline = ctx.Deadline()
		sent = true
		return nil
	})

	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		// net/http cancels the request's context when the handler returns.
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest("POST", "/auth/password-reset/request", bytes.NewBufferString(`{"email":"larry@example.com"}`))
		rec := httptest.NewRecorder()
		a.Routes().ServeHTTP(rec, req.WithContext(ctx))
		cancel()
		answered <- rec
	}()
	<-started

	select {
	case rec := <-answered:
		if rec.Code != http.StatusOK {
			t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	case <-time.After(2 * time.Second):
		close(release)
		<-answered
		t.Fatal("no answer after 2 seconds while the sender was blocked")
	}

	time.AfterFunc(50*time.Millisecond, func() { close(release) })
	a.Wait()
	if !sent {
		t.Fatal("expected Wait to block until the sender finished")
	}
	if ctxErr != nil {
		t.Errorf("expected the sender's context to outlive the request, got %v", ctxErr)
	}
	if !hasDeadline {
		t.Error("expected the sender's context to have a deadline")
	}
}

func TestPasswordResetRequest_ResetUnknownEmail(t *testing.T) {
	useMinPasswordCost(t)

	tests := []struct {
		name        string
		email       string
		storeErr    error
		wantUnknown []string
		wantSends   int
	}{
		{name: "known address", email: "larry@example.com", wantSends: 1},
		{name: "known address without a password", email: "oauth@example.com", wantSends: 1},
		{name: "unknown address", email: " nobody@example.com ", wantUnknown: []string{"nobody@example.com"}},
		{name: "failing store", email: "nobody@example.com", storeErr: errors.New("connection refused")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			captureLog(t)
			a, users, _, _, sender := newTestAuthWithReset()
			registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")
			if _, err := users.CreateUser(context.Background(), "oauth@example.com", "", "Oona"); err != nil {
				t.Fatalf("create user: %v", err)
			}
			a.config.UserStore = &lookupErrUserStore{memoryUserStore: users, err: tt.storeErr}
			var unknown []string
			a.config.ResetUnknownEmail = func(ctx context.Context, email string) error {
				unknown = append(unknown, email)
				return nil
			}

			rec := postReset(a, "request", `{"email":"`+tt.email+`"}`)
			a.Wait()

			want := `{"message":"If an account with that email exists, a reset link has been sent."}`
			if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
				t.Errorf("expected 200 %s, got %d %s", want, rec.Code, rec.Body.String())
			}
			if !slices.Equal(unknown, tt.wantUnknown) {
				t.Errorf("expected the callback for %q, got %q", tt.wantUnknown, unknown)
			}
			if sender.sendCount() != tt.wantSends {
				t.Errorf("expected %d reset emails, got %d", tt.wantSends, sender.sendCount())
			}
		})
	}
}

func TestPasswordResetRequest_UnknownEmailWithoutCallbackLogsNothing(t *testing.T) {
	logs := captureLog(t)
	a, _, _, _, _ := newTestAuthWithReset()

	postReset(a, "request", `{"email":"nobody@example.com"}`)
	a.Wait()

	if logs.Len() != 0 {
		t.Errorf("expected no log lines, got %s", logs)
	}
}

func TestPasswordResetRequest_LogsAFailureOnceWithoutTheAddressOrTheToken(t *testing.T) {
	useMinPasswordCost(t)
	const known, unknown = "larry@example.com", "nobody@example.com"
	quoting := func(text string) error { return errors.New("connection refused for " + text) }

	tests := []struct {
		name     string
		email    string
		setup    func(a *Auth, users *memoryUserStore, resets *memoryResetTokenStore)
		wantUser bool
	}{
		{"user lookup", known, func(a *Auth, users *memoryUserStore, _ *memoryResetTokenStore) {
			a.config.UserStore = &lookupErrUserStore{memoryUserStore: users, err: quoting("(email)=(" + known + ")")}
		}, false},
		{"cooldown", known, func(a *Auth, _ *memoryUserStore, resets *memoryResetTokenStore) {
			a.config.ResetTokenStore = &errResetTokenStore{memoryResetTokenStore: resets, recentErr: quoting(known)}
		}, true},
		{"saving the token", known, func(a *Auth, _ *memoryUserStore, resets *memoryResetTokenStore) {
			a.config.ResetTokenStore = &errResetTokenStore{memoryResetTokenStore: resets, createErr: quoting(known)}
		}, true},
		{"sender", known, func(a *Auth, _ *memoryUserStore, _ *memoryResetTokenStore) {
			a.config.PasswordResetSender = senderFunc(func(_ context.Context, email, token string) error {
				return quoting(`<LARRY@Example.com>, "https://mail.test/send?to=larry%40example.com&link=https://app.test/#` + token + `"`)
			})
		}, true},
		{"callback", unknown, func(a *Auth, _ *memoryUserStore, _ *memoryResetTokenStore) {
			a.config.ResetUnknownEmail = func(_ context.Context, email string) error { return quoting(email) }
		}, false},
		{"callback with something else than an address", "my secret password", func(a *Auth, _ *memoryUserStore, _ *memoryResetTokenStore) {
			a.config.ResetUnknownEmail = func(_ context.Context, email string) error { return quoting(email) }
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLog(t)
			a, users, _, resets, _ := newTestAuthWithReset()
			user := registerUser(t, a, known, "strongpassword123", "Larry").User
			tt.setup(a, users, resets)

			rec := postReset(a, "request", `{"email":"`+tt.email+`"}`)
			a.Wait()

			if rec.Code != http.StatusOK {
				t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			got := logs.String()
			if strings.Count(got, "\n") != 1 || !strings.Contains(got, "connection refused") {
				t.Errorf("expected one log line with the error, got %q", got)
			}
			if strings.Contains(got, user.ID.String()) != tt.wantUser {
				t.Errorf("expected the user ID in the log: %v, got %q", tt.wantUser, got)
			}
			assertNoAddressOrToken(t, got, tt.email)
		})
	}
}

func TestPasswordResetRequest_LogHidesAllOfAnAddressTheAppLowercased(t *testing.T) {
	logs := captureLog(t)
	a, _, _, _, _ := newTestAuthWithReset()
	a.config.ResetUnknownEmail = func(_ context.Context, email string) error {
		return errors.New("invalid to: " + strings.ToLower(email))
	}

	postReset(a, "request", `{"email":"Nobody=Home@Example.com"}`)
	a.Wait()

	if got := logs.String(); !strings.Contains(got, "invalid to: [redacted]") {
		t.Errorf("expected the whole address to be redacted, got %q", got)
	}
}

func assertNoAddressOrToken(t *testing.T, logs, email string) {
	t.Helper()
	lower := strings.ToLower(logs)
	if strings.Contains(lower, email) || strings.Contains(lower, url.QueryEscape(email)) {
		t.Errorf("expected no address in the log, got %q", logs)
	}
	if regexp.MustCompile(`[0-9a-f]{64}`).MatchString(lower) {
		t.Errorf("expected no token in the log, got %q", logs)
	}
}

func TestPasswordResetRequest_PanickingSenderIsLogged(t *testing.T) {
	useMinPasswordCost(t)
	logs := captureLog(t)
	a, _, _, _, _ := newTestAuthWithReset()
	registerUser(t, a, "larry@example.com", "strongpassword123", "Larry")
	a.config.PasswordResetSender = senderFunc(func(_ context.Context, email, token string) error {
		panic("no template for " + email + " and " + token)
	})

	rec := postReset(a, "request", `{"email":"larry@example.com"}`)
	a.Wait()

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	got := logs.String()
	if strings.Count(got, "panicked: no template for") != 1 || !strings.Contains(got, "password_reset_test.go") {
		t.Errorf("expected the panic and its stack in the log once, got %q", got)
	}
	assertNoAddressOrToken(t, got, "larry@example.com")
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
			a.config.ResetTokenStore = &errResetTokenStore{memoryResetTokenStore: resetStore, markErr: tt.err}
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

func TestPasswordResetCheck_UsableTokenGivesTheEmailAndStaysUsable(t *testing.T) {
	useMinPasswordCost(t)
	a, _, _, resetStore, _ := newTestAuthWithReset()
	user := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry").User
	token := saveResetToken(t, resetStore, user)

	for range 2 {
		rec := postReset(a, "check", `{"token":"`+token+`"}`)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"email":"larry@example.com"}` {
			t.Fatalf("expected 200 with only the email, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	if rec := postReset(a, "confirm", `{"token":"`+token+`","password":"newstrongpassword456"}`); rec.Code != http.StatusOK {
		t.Errorf("confirm after the checks: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPasswordReset_CheckAndConfirmRejectTheSameTokens(t *testing.T) {
	useMinPasswordCost(t)
	a, _, _, resetStore, _ := newTestAuthWithReset()
	user := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry").User

	used := saveResetToken(t, resetStore, user)
	if err := resetStore.MarkResetTokenUsed(context.Background(), hashToken(used)); err != nil {
		t.Fatalf("mark token used: %v", err)
	}
	err := resetStore.CreateResetToken(context.Background(), ResetToken{
		TokenHash: hashToken("expired-token"),
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(-time.Second),
	})
	if err != nil {
		t.Fatalf("save reset token: %v", err)
	}

	tests := []struct {
		name  string
		token string
		want  string
	}{
		{"unknown", "no-such-token", "invalid_token"},
		{"used", used, "token_used"},
		{"expired", "expired-token", "token_expired"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, action := range []string{"check", "confirm"} {
				rec := postReset(a, action, `{"token":"`+tt.token+`","password":"newstrongpassword456"}`)
				if rec.Code != http.StatusGone || errorCode(rec) != tt.want {
					t.Errorf("%s: expected 410 %s, got %d: %s", action, tt.want, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestPasswordResetCheck_MissingUserOrFailingStore(t *testing.T) {
	useMinPasswordCost(t)
	down := errors.New("connection refused")

	tests := []struct {
		name     string
		tokenErr error
		userErr  error
		code     int
		want     string
	}{
		{"user is gone", nil, ErrUserNotFound, http.StatusGone, "invalid_token"},
		{"user lookup fails", nil, down, http.StatusInternalServerError, "internal"},
		{"token lookup fails", down, nil, http.StatusInternalServerError, "internal"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, users, _, resetStore, _ := newTestAuthWithReset()
			user := registerUser(t, a, "larry@example.com", "strongpassword123", "Larry").User
			token := saveResetToken(t, resetStore, user)
			a.config.UserStore = &lookupErrUserStore{memoryUserStore: users, err: tt.userErr}
			a.config.ResetTokenStore = &errResetTokenStore{memoryResetTokenStore: resetStore, getErr: tt.tokenErr}

			rec := postReset(a, "check", `{"token":"`+token+`"}`)

			if rec.Code != tt.code || errorCode(rec) != tt.want {
				t.Errorf("expected %d %s, got %d: %s", tt.code, tt.want, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestPasswordResetCheck_BadBody(t *testing.T) {
	a, _, _, _, _ := newTestAuthWithReset()

	if rec := postReset(a, "check", `{}`); rec.Code != http.StatusBadRequest || errorCode(rec) != "missing_fields" {
		t.Errorf("missing token: expected 400 missing_fields, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postReset(a, "check", `{`); rec.Code != http.StatusBadRequest || errorCode(rec) != "invalid_json" {
		t.Errorf("invalid JSON: expected 400 invalid_json, got %d: %s", rec.Code, rec.Body.String())
	}
}
