package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// gitHubServer answers the device code URL with deviceAnswer and the token URL with tokenAnswers in turn,
// repeating the last one. It records every form it receives.
type gitHubServer struct {
	t            *testing.T
	deviceAnswer string
	tokenAnswers []string

	mu    sync.Mutex
	forms []map[string][]string
	polls int
}

func newGitHubServer(t *testing.T, deviceAnswer string, tokenAnswers ...string) (*gitHubServer, GitHubApp) {
	s := &gitHubServer{t: t, deviceAnswer: deviceAnswer, tokenAnswers: tokenAnswers}
	server := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(server.Close)
	return s, GitHubApp{ClientID: "Iv23-test", DeviceCodeURL: server.URL + "/device", TokenURL: server.URL + "/token"}
}

func (s *gitHubServer) serve(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.t.Error(err)
	}
	if r.Header.Get("Accept") != "application/json" {
		s.t.Errorf("%s request has Accept %q", r.URL.Path, r.Header.Get("Accept"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forms = append(s.forms, r.PostForm)
	answer := s.deviceAnswer
	if r.URL.Path == "/token" {
		answer = s.tokenAnswers[min(s.polls, len(s.tokenAnswers)-1)]
		s.polls++
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write([]byte(answer)); err != nil {
		s.t.Error(err)
	}
}

// recordSleeps returns a sleep function that records each wait instead of waiting.
func recordSleeps(sleeps *[]time.Duration) func(context.Context, time.Duration) error {
	return func(ctx context.Context, d time.Duration) error {
		*sleeps = append(*sleeps, d)
		return ctx.Err()
	}
}

const testDeviceAnswer = `{"device_code":"dev-1","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","interval":5,"expires_in":900}`

func TestGitHubDeviceLoginPollsUntilApproved(t *testing.T) {
	server, app := newGitHubServer(t, testDeviceAnswer,
		`{"error":"authorization_pending"}`,
		`{"error":"slow_down","interval":10}`,
		`{"access_token":"ghu_real","refresh_token":"ghr_real","expires_in":28800,"refresh_token_expires_in":15897600}`,
	)
	client := &http.Client{}
	code, err := app.RequestDeviceCode(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	if code.UserCode != "ABCD-1234" || code.VerificationURI != "https://github.com/login/device" || code.Interval != 5*time.Second {
		t.Fatalf("device code = %+v", code)
	}
	var sleeps []time.Duration
	login, err := app.PollToken(t.Context(), client, code, recordSleeps(&sleeps))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(sleeps, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second}) {
		t.Fatalf("sleeps = %v", sleeps)
	}
	for i, form := range server.forms {
		if strings.Join(form["client_id"], ",") != "Iv23-test" || form["client_secret"] != nil {
			t.Fatalf("request %d form = %v", i, form)
		}
		if i == 0 {
			continue
		}
		if strings.Join(form["grant_type"], ",") != "urn:ietf:params:oauth:grant-type:device_code" || strings.Join(form["device_code"], ",") != "dev-1" {
			t.Fatalf("poll %d form = %v", i, form)
		}
	}
	if login.AccessToken != "ghu_real" || login.RefreshToken != "ghr_real" || login.GitHub == nil || login.GitHub.ClientID != "Iv23-test" {
		t.Fatalf("login = %+v", login)
	}
	if expiry := time.Until(login.ExpiresAt); expiry < 8*time.Hour-time.Minute || expiry > 8*time.Hour {
		t.Fatalf("login expires in %v", expiry)
	}
}

func TestGitHubDeviceLoginStops(t *testing.T) {
	cases := []struct {
		name    string
		device  string
		answer  string
		cancel  bool
		want    string
		maxPoll int
	}{
		{name: "denied", device: testDeviceAnswer, answer: `{"error":"access_denied"}`, want: "denied", maxPoll: 1},
		{name: "expired token", device: testDeviceAnswer, answer: `{"error":"expired_token"}`, want: "expired", maxPoll: 1},
		{
			name:    "code runs out",
			device:  `{"device_code":"dev-1","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","interval":5,"expires_in":10}`,
			answer:  `{"error":"authorization_pending"}`,
			want:    "expired",
			maxPoll: 2,
		},
		{name: "cancelled", device: testDeviceAnswer, answer: `{"error":"authorization_pending"}`, cancel: true, maxPoll: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, app := newGitHubServer(t, tc.device, tc.answer)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			code, err := app.RequestDeviceCode(ctx, &http.Client{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.cancel {
				cancel()
			}
			var sleeps []time.Duration
			login, err := app.PollToken(ctx, &http.Client{}, code, recordSleeps(&sleeps))
			if err == nil || login.AccessToken != "" {
				t.Fatalf("login = %+v, err = %v", login, err)
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if !tc.cancel && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if server.polls > tc.maxPoll {
				t.Fatalf("polled %d times, want at most %d", server.polls, tc.maxPoll)
			}
		})
	}
}

func TestGitHubTokenWithoutExpiry(t *testing.T) {
	_, app := newGitHubServer(t, testDeviceAnswer, `{"access_token":"ghu_real"}`)
	code, err := app.RequestDeviceCode(t.Context(), &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	var sleeps []time.Duration
	login, err := app.PollToken(t.Context(), &http.Client{}, code, recordSleeps(&sleeps))
	if err != nil {
		t.Fatal(err)
	}
	if !login.ExpiresAt.IsZero() || login.RefreshToken != "" || login.AccessToken != "ghu_real" {
		t.Fatalf("login = %+v", login)
	}
}

func TestGitHubRefreshRotatesTheRefreshToken(t *testing.T) {
	server, app := newGitHubServer(t, "", `{"access_token":"ghu-2","refresh_token":"ghr-2","expires_in":28800}`)
	login, err := app.Refresh(t.Context(), &http.Client{}, Login{AccessToken: "ghu-1", RefreshToken: "ghr-1", GitHub: &app})
	if err != nil {
		t.Fatal(err)
	}
	form := server.forms[0]
	if strings.Join(form["grant_type"], ",") != "refresh_token" || strings.Join(form["refresh_token"], ",") != "ghr-1" ||
		strings.Join(form["client_id"], ",") != "Iv23-test" || form["client_secret"] != nil {
		t.Fatalf("refresh form = %v", form)
	}
	if login.AccessToken != "ghu-2" || login.RefreshToken != "ghr-2" || login.GitHub == nil {
		t.Fatalf("login = %+v", login)
	}
}

func TestGitHubRefreshErrorIsAnError(t *testing.T) {
	_, app := newGitHubServer(t, "", `{"error":"bad_refresh_token","error_description":"The refresh token passed is incorrect or expired."}`)
	login, err := app.Refresh(t.Context(), &http.Client{}, Login{AccessToken: "ghu-1", RefreshToken: "ghr-1", GitHub: &app})
	if err == nil || login.AccessToken != "" {
		t.Fatalf("login = %+v, err = %v", login, err)
	}
	if !strings.Contains(err.Error(), "bad_refresh_token") || !strings.Contains(err.Error(), "login again") || strings.Contains(err.Error(), "ghr-1") {
		t.Fatalf("err = %v", err)
	}
}

func TestGitHubSetupHoldsOnlyTheStub(t *testing.T) {
	want := "export GH_TOKEN=clavis_stub_github_ab\n" +
		"git config --global credential.https://github.com.helper '!gh auth git-credential'"
	if got := GitHubSetup("clavis_stub_github_ab"); got != want {
		t.Fatalf("setup = %q", got)
	}
}
