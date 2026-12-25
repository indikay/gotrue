package api

import (
	"context"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/models"
)

// One atomic statement per completed event. Contending replicas serialize on
// the user row. No old sessions, IPs, tokens or raw headers are read or stored.
const claimPasswordChange = `
WITH claimed AS (
    INSERT INTO security_mail_state AS state (user_id, password_at) VALUES (?, ?)
    ON CONFLICT (user_id) DO UPDATE SET password_at = EXCLUDED.password_at
    WHERE state.password_at IS NULL OR state.password_at < EXCLUDED.password_at
    RETURNING 1
)
SELECT EXISTS (SELECT 1 FROM claimed) AS notify`

const claimNewDevice = `
WITH claimed AS (
    INSERT INTO security_mail_state AS state (user_id, devices) VALUES (?, ARRAY[?]::text[])
    ON CONFLICT (user_id) DO UPDATE SET devices = state.devices || EXCLUDED.devices
    WHERE NOT state.devices @> EXCLUDED.devices
    RETURNING cardinality(devices) AS device_count
)
SELECT EXISTS (SELECT 1 FROM claimed WHERE device_count > 1) AS notify`

// Only remember an allowlisted OS from interactive browser sessions. A change
// of browser or version alone is insufficient. This is not a hardware ID and
// must never be used to grant access or as an authentication factor.
func signInDevice(agent string) string {
	ua := strings.ToLower(agent)
	if !strings.HasPrefix(ua, "mozilla/") || strings.Contains(ua, "bot") ||
		strings.Contains(ua, "crawler") || strings.Contains(ua, "spider") ||
		strings.Contains(ua, "headless") || strings.Contains(ua, "; wv)") {
		return ""
	}
	for _, browser := range []string{"edg/", "edgios/", "edga/", "opr/", "samsungbrowser/",
		"firefox/", "fxios/", "crios/", "chrome/", "safari/"} {
		if !strings.Contains(ua, browser) {
			continue
		}
		switch {
		case strings.Contains(ua, "android"):
			return "Android"
		case strings.Contains(ua, "iphone"):
			return "iOS"
		case strings.Contains(ua, "ipad"):
			return "iPadOS"
		case strings.Contains(ua, "windows nt"):
			return "Windows"
		case strings.Contains(ua, "cros "):
			return "ChromeOS"
		case strings.Contains(ua, "macintosh"):
			return "macOS"
		case strings.Contains(ua, "linux"):
			return "Linux"
		}
		break
	}
	return ""
}

func (a *API) notifyLogin(token *AccessTokenResponse, agent string) {
	if token == nil || token.User == nil || token.Token == "" {
		return
	}
	if device := signInDevice(agent); device != "" {
		a.securityNotice(token.User, device)
	}
}

func (a *API) notifyPassword(user *models.User) {
	if user != nil && !user.UpdatedAt.IsZero() {
		a.securityNotice(user, "")
	}
}

// Only called after the outer transaction returns successfully. Claim first
// and dispatch at most once, even if the email provider times out. A mail or
// schema outage must not fail authentication or revoke a completed change.
var securityMailSlots = make(chan struct{}, 16)

func (a *API) securityNotice(user *models.User, device string) {
	cfg := a.config
	if !cfg.UseMailService || cfg.MailService.URL == "" || !user.IsConfirmed() ||
		user.DeletedAt != nil || strings.TrimSpace(user.GetEmail()) == "" {
		return
	}
	site, err := url.Parse(cfg.SiteURL)
	if err != nil || site.Scheme != "https" {
		return
	}
	switch strings.ToLower(site.Hostname()) {
	case "beta.indikay.dev", "indikay.com":
	default:
		return
	}
	select {
	case securityMailSlots <- struct{}{}:
	default:
		log.Print("security mail: capacity reached")
		return
	}
	// Copy just the envelope. Do not retain a login token, raw user object
	// or request context in a background worker.
	locale, _ := user.UserMetaData["locale"].(string)
	recipient := &models.User{ID: user.ID, UserMetaData: models.JSONMap{"locale": locale}}
	to, updated, now := user.GetEmail(), user.UpdatedAt, a.Now().UTC()
	go func() {
		defer func() { <-securityMailSlots }()
		query := claimNewDevice
		var value any = device
		if device == "" {
			query, value = claimPasswordChange, updated
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var result struct {
			Notify bool `db:"notify"`
		}
		err := a.db.WithContext(ctx).RawQuery(query, recipient.ID.String(), value).First(&result)
		cancel()
		if err != nil {
			log.Print("security mail: claim failed")
			return
		}
		if !result.Notify {
			return
		}
		mailConfig := *cfg
		if mailConfig.MailService.Timeout <= 0 || mailConfig.MailService.Timeout > 5 {
			mailConfig.MailService.Timeout = 5
		}
		client := mailer.NewMailService(mailConfig.SiteURL, &mailConfig, nil)
		if client.SecurityNotice(recipient, to, device, now) != nil {
			log.Print("security mail: dispatch unconfirmed")
		}
	}()
}
