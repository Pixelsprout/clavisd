package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GitHubHosts receive the access token of a GitHub App login: git over HTTPS, the REST API and uploads.
var GitHubHosts = []string{"github.com", "api.github.com", "uploads.github.com"}

const (
	gitHubDeviceCodeURL = "https://github.com/login/device/code"
	gitHubTokenURL      = "https://github.com/login/oauth/access_token"
	deviceGrantType     = "urn:ietf:params:oauth:grant-type:device_code"
	slowDownStep        = 5 * time.Second // RFC 8628: each slow_down adds five seconds to the interval
)

// GitHubApp logs in to a GitHub App as the user, with the device flow. The device flow needs no client secret,
// for the login or for a refresh, so the client ID is all that Clavis keeps.
type GitHubApp struct {
	ClientID      string `json:"client_id"`
	DeviceCodeURL string `json:"device_code_url"`
	TokenURL      string `json:"token_url"`
}

// DeviceCode is what the user types on the verification page, and what Clavis polls with.
type DeviceCode struct {
	DeviceCode      string
	UserCode        string
	VerificationURI string
	Interval        time.Duration
	ExpiresIn       time.Duration
}

// NewGitHubApp returns the github.com login of the app with this client ID.
func NewGitHubApp(clientID string) GitHubApp {
	return GitHubApp{ClientID: clientID, DeviceCodeURL: gitHubDeviceCodeURL, TokenURL: gitHubTokenURL}
}

// gitHubAnswer holds the fields of every GitHub device-flow answer. GitHub reports an error with status 200.
type gitHubAnswer struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	Interval        int    `json:"interval"`
	ExpiresIn       int    `json:"expires_in"`
	AccessToken     string `json:"access_token"`
	RefreshToken    string `json:"refresh_token"`
	Error           string `json:"error"`
}

// RequestDeviceCode starts a login. The user approves it on the verification page.
func (g GitHubApp) RequestDeviceCode(ctx context.Context, client *http.Client) (DeviceCode, error) {
	answer, err := g.post(ctx, client, g.DeviceCodeURL, url.Values{"client_id": {g.ClientID}})
	if err != nil {
		return DeviceCode{}, fmt.Errorf("request device code: %w", err)
	}
	if answer.Error != "" {
		return DeviceCode{}, fmt.Errorf("request device code: GitHub answered %s", answer.Error)
	}
	if answer.DeviceCode == "" || answer.UserCode == "" {
		return DeviceCode{}, errors.New("request device code: answer has no code")
	}
	return DeviceCode{
		DeviceCode:      answer.DeviceCode,
		UserCode:        answer.UserCode,
		VerificationURI: answer.VerificationURI,
		Interval:        time.Duration(answer.Interval) * time.Second,
		ExpiresIn:       time.Duration(answer.ExpiresIn) * time.Second,
	}, nil
}

// PollToken waits for the user to approve the device code and returns the login. It stops when the code
// expires, when the user denies the login, or when ctx ends.
func (g GitHubApp) PollToken(ctx context.Context, client *http.Client, code DeviceCode, sleep func(context.Context, time.Duration) error) (Login, error) {
	interval := code.Interval
	var waited time.Duration
	for {
		if waited+interval > code.ExpiresIn {
			return Login{}, errors.New("the device code expired; run login again")
		}
		if err := sleep(ctx, interval); err != nil {
			return Login{}, fmt.Errorf("wait for approval: %w", err)
		}
		waited += interval
		answer, err := g.post(ctx, client, g.TokenURL, url.Values{
			"client_id":   {g.ClientID},
			"device_code": {code.DeviceCode},
			"grant_type":  {deviceGrantType},
		})
		if err != nil {
			return Login{}, fmt.Errorf("poll for token: %w", err)
		}
		switch answer.Error {
		case "":
			return g.login(answer)
		case "authorization_pending":
		case "slow_down":
			interval += slowDownStep
			if answered := time.Duration(answer.Interval) * time.Second; answered > interval {
				interval = answered
			}
		case "access_denied":
			return Login{}, errors.New("the login was denied on GitHub")
		case "expired_token":
			return Login{}, errors.New("the device code expired; run login again")
		default:
			return Login{}, fmt.Errorf("poll for token: GitHub answered %s", answer.Error)
		}
	}
}

// Refresh gets a new access token. GitHub rotates the refresh token, so the old one stops working.
func (g GitHubApp) Refresh(ctx context.Context, client *http.Client, login Login) (Login, error) {
	answer, err := g.post(ctx, client, g.TokenURL, url.Values{
		"client_id":     {g.ClientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {login.RefreshToken},
	})
	if err != nil {
		return Login{}, fmt.Errorf("refresh token: %w", err)
	}
	if answer.Error != "" {
		return Login{}, fmt.Errorf("refresh token: GitHub answered %s; run login again", answer.Error)
	}
	return g.login(answer)
}

// login turns a token answer into a login that remembers this app. No expires_in means the token never expires.
func (g GitHubApp) login(answer gitHubAnswer) (Login, error) {
	if answer.AccessToken == "" {
		return Login{}, errors.New("token answer has no access token")
	}
	app := g
	login := Login{AccessToken: answer.AccessToken, RefreshToken: answer.RefreshToken, GitHub: &app}
	if answer.ExpiresIn > 0 {
		login.ExpiresAt = time.Now().Add(time.Duration(answer.ExpiresIn) * time.Second)
	}
	return login, nil
}

// post sends form to address and decodes the JSON answer. Only the status of a failed answer is shown,
// because a token answer can hold credentials.
func (g GitHubApp) post(ctx context.Context, client *http.Client, address string, form url.Values) (_ gitHubAnswer, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return gitHubAnswer{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Without it GitHub answers form-encoded.
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return gitHubAnswer{}, fmt.Errorf("send request: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return gitHubAnswer{}, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var answer gitHubAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer); err != nil {
		return gitHubAnswer{}, fmt.Errorf("parse answer: %w", err)
	}
	return answer, nil
}

// GitHubSetup returns the commands that give the stub to gh and to git. They hold no real token.
func GitHubSetup(stub string) string {
	return "export GH_TOKEN=" + stub + "\n" +
		"git config --global credential.https://github.com.helper '!gh auth git-credential'"
}
