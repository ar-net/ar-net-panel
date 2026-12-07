package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// xoauth2Auth implements smtp.Auth for Microsoft / Google XOAUTH2.
type xoauth2Auth struct {
	username, accessToken string
}

func (a *xoauth2Auth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("user=" + a.username + "\x01auth=Bearer " + a.accessToken + "\x01\x01")
	return "XOAUTH2", resp, nil
}

func (a *xoauth2Auth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, fmt.Errorf("notify: unexpected XOAUTH2 challenge: %s", string(fromServer))
	}
	return nil, nil
}

// RefreshMicrosoftToken exchanges a refresh token for an access token.
func RefreshMicrosoftToken(ctx context.Context, tenant, clientID, clientSecret, refreshToken string) (accessToken string, expires time.Time, err error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		tenant = "common"
	}
	if clientID == "" || refreshToken == "" {
		return "", time.Time{}, fmt.Errorf("notify: oauth2 missing client_id or refresh_token")
	}
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("scope", "https://outlook.office365.com/SMTP.Send offline_access")
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	endpoint := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(tenant))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", time.Time{}, fmt.Errorf("notify: oauth2 token status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", time.Time{}, err
	}
	if out.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("notify: oauth2 empty access_token (%s %s)", out.Error, out.ErrorDesc)
	}
	sec := out.ExpiresIn
	if sec <= 0 {
		sec = 3500
	}
	return out.AccessToken, time.Now().UTC().Add(time.Duration(sec) * time.Second), nil
}
