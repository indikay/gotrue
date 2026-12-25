package mailer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/badoux/checkmail"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
)

// Numeric values match email/server.proto in email-service.
const (
	sendConfirmation     = 12
	sendRecovery         = 13
	sendPasswordChanged  = 28
	sendNewDevice        = 29
	sendInvitation       = 31
	sendMagicLink        = 32
	sendEmailChange      = 33
	sendReauthentication = 34
)

type EmailBody struct {
	UserID string `json:"userId,omitempty"`
	To     string `json:"to"`
	Action int    `json:"action"`
	Data   string `json:"data"`
	Locale string `json:"locale"`
}

// TemplateMailer will send mail and use templates from the site for easy mail styling
type MailService struct {
	SiteURL string
	Config  *conf.GlobalConfiguration
	Mailer  MailClient
}

func NewMailService(SiteURL string, Config *conf.GlobalConfiguration, Mailer MailClient) *MailService {
	return &MailService{SiteURL: SiteURL, Config: Config, Mailer: Mailer}
}

// ValidateEmail returns nil if the email is valid,
// otherwise an error indicating the reason it is invalid
func (m MailService) ValidateEmail(email string) error {
	return checkmail.ValidateFormat(email)
}

// Only the fields required by each message leave the authentication service.
// Do not send raw user metadata or separate copies of the link tokens.
func (m *MailService) localized(user *models.User, to string, action int, fields map[string]string) error {
	// An empty recipient would allow the email service to substitute the
	// profile address, which must never receive the new address's token.
	if strings.TrimSpace(to) == "" {
		return fmt.Errorf("missing recipient for email action %d", action)
	}
	locale, _ := user.UserMetaData["locale"].(string)
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string][]EmailBody{"data": {{
		UserID: user.ID.String(), To: to, Action: action, Data: string(data), Locale: locale,
	}}})
	if err != nil {
		return err
	}
	client := http.Client{
		Timeout:       time.Second * time.Duration(m.Config.MailService.Timeout),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// Never retry an ambiguous delivery. A timeout may follow an accepted send.
	resp, err := client.Post(m.Config.MailService.URL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result struct {
		Code     *json.Number
		MsgKey   string
		ProtoKey string `json:"msg_key"`
	}
	if resp.StatusCode/100 != 2 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) != nil {
		return fmt.Errorf("email service rejected action %d", action)
	}
	// Protobuf JSON can encode an int64 as "0", or omit its zero value.
	const success = "SEND_EMAIL_SUCCESS"
	if (result.Code != nil && result.Code.String() != "0") ||
		(result.MsgKey != "" && result.MsgKey != success) ||
		(result.ProtoKey != "" && result.ProtoKey != success) ||
		(result.Code == nil && result.MsgKey == "" && result.ProtoKey == "") {
		return fmt.Errorf("email service did not confirm action %d", action)
	}
	return nil
}

func displayName(user *models.User) string {
	if name, ok := user.UserMetaData["name"].(string); ok && name != "" {
		return name
	}
	return user.GetEmail()
}

// InviteMail sends a invite mail to a new user
func (m *MailService) InviteMail(user *models.User, otp, referrerURL string, externalURL *url.URL) error {
	path, err := getPath(m.Config.Mailer.URLPaths.Invite, &EmailParams{
		Token:      user.ConfirmationToken,
		Type:       "invite",
		RedirectTo: referrerURL,
	})

	if err != nil {
		return err
	}

	return m.localized(user, user.GetEmail(), sendInvitation, map[string]string{
		"SiteURL": m.Config.SiteURL, "ConfirmationURL": externalURL.ResolveReference(path).String(), "Token": otp,
	})
}

// ConfirmationMail sends a signup confirmation mail to a new user
func (m *MailService) ConfirmationMail(user *models.User, otp, referrerURL string, externalURL *url.URL) error {

	path, err := getPath(m.Config.Mailer.URLPaths.Confirmation, &EmailParams{
		Token:      user.ConfirmationToken,
		Type:       "signup",
		RedirectTo: referrerURL,
	})
	if err != nil {
		return err
	}

	return m.localized(user, user.GetEmail(), sendConfirmation, map[string]string{
		"username": displayName(user), "verifyUrl": externalURL.ResolveReference(path).String(),
	})
}

// ReauthenticateMail sends a reauthentication mail to an authenticated user
func (m *MailService) ReauthenticateMail(user *models.User, otp string) error {
	return m.localized(user, user.GetEmail(), sendReauthentication, map[string]string{"Token": otp})
}

// EmailChangeMail sends an email change confirmation mail to a user
func (m *MailService) EmailChangeMail(user *models.User, otpNew, otpCurrent, referrerURL string, externalURL *url.URL) error {
	targets := []struct{ address, code, hash string }{{user.EmailChange, otpNew, user.EmailChangeTokenNew}}
	if m.Config.Mailer.SecureEmailChangeEnabled && user.GetEmail() != "" {
		targets = append(targets, struct{ address, code, hash string }{user.GetEmail(), otpCurrent, user.EmailChangeTokenCurrent})
	}
	for _, t := range targets {
		path, err := getPath(m.Config.Mailer.URLPaths.EmailChange, &EmailParams{Token: t.hash, Type: "email_change", RedirectTo: referrerURL})
		if err != nil {
			return err
		}
		if err = m.localized(user, t.address, sendEmailChange, map[string]string{
			"Email": user.GetEmail(), "NewEmail": user.EmailChange, "ConfirmationURL": externalURL.ResolveReference(path).String(), "Token": t.code,
		}); err != nil {
			return err
		}
	}
	return nil
}

// RecoveryMail sends a password recovery mail
func (m *MailService) RecoveryMail(user *models.User, otp, referrerURL string, externalURL *url.URL) error {
	path, err := getPath(m.Config.Mailer.URLPaths.Recovery, &EmailParams{
		Token:      user.RecoveryToken,
		Type:       "recovery",
		RedirectTo: referrerURL,
	})
	if err != nil {
		return err
	}

	return m.localized(user, user.GetEmail(), sendRecovery, map[string]string{
		"username": displayName(user), "resetPasswordUrl": externalURL.ResolveReference(path).String(),
	})
}

// MagicLinkMail sends a login link mail
func (m *MailService) MagicLinkMail(user *models.User, otp, referrerURL string, externalURL *url.URL) error {
	path, err := getPath(m.Config.Mailer.URLPaths.Recovery, &EmailParams{
		Token:      user.RecoveryToken,
		Type:       "magiclink",
		RedirectTo: referrerURL,
	})
	if err != nil {
		return err
	}

	return m.localized(user, user.GetEmail(), sendMagicLink, map[string]string{
		"ConfirmationURL": externalURL.ResolveReference(path).String(), "Token": otp,
	})
}

// Send can be used to send one-off emails to users
func (m MailService) Send(user *models.User, subject, body string, data map[string]interface{}) error {
	return m.Mailer.Mail(
		user.GetEmail(),
		subject,
		"",
		body,
		data,
	)
}

// GetEmailActionLink returns a magiclink, recovery or invite link based on the actionType passed.
func (m MailService) GetEmailActionLink(user *models.User, actionType, referrerURL string, externalURL *url.URL) (string, error) {
	var err error
	var path *url.URL

	switch actionType {
	case "magiclink":
		path, err = getPath(m.Config.Mailer.URLPaths.Recovery, &EmailParams{
			Token:      user.RecoveryToken,
			Type:       "magiclink",
			RedirectTo: referrerURL,
		})
	case "recovery":
		path, err = getPath(m.Config.Mailer.URLPaths.Recovery, &EmailParams{
			Token:      user.RecoveryToken,
			Type:       "recovery",
			RedirectTo: referrerURL,
		})
	case "invite":
		path, err = getPath(m.Config.Mailer.URLPaths.Invite, &EmailParams{
			Token:      user.ConfirmationToken,
			Type:       "invite",
			RedirectTo: referrerURL,
		})
	case "signup":
		path, err = getPath(m.Config.Mailer.URLPaths.Confirmation, &EmailParams{
			Token:      user.ConfirmationToken,
			Type:       "signup",
			RedirectTo: referrerURL,
		})
	case "email_change_current":
		path, err = getPath(m.Config.Mailer.URLPaths.EmailChange, &EmailParams{
			Token:      user.EmailChangeTokenCurrent,
			Type:       "email_change",
			RedirectTo: referrerURL,
		})
	case "email_change_new":
		path, err = getPath(m.Config.Mailer.URLPaths.EmailChange, &EmailParams{
			Token:      user.EmailChangeTokenNew,
			Type:       "email_change",
			RedirectTo: referrerURL,
		})
	default:
		return "", fmt.Errorf("invalid email action link type: %s", actionType)
	}
	if err != nil {
		return "", err
	}
	return externalURL.ResolveReference(path).String(), nil
}

// SecurityNotice sends only allowlisted details after an authenticated change.
func (m *MailService) SecurityNotice(user *models.User, to, device string, at time.Time) error {
	fields := map[string]string{"eventTime": at.UTC().Format("2006-01-02 15:04:05 UTC")}
	action := sendPasswordChanged
	if device != "" {
		fields["device"] = device
		action = sendNewDevice
	}
	return m.localized(user, to, action, fields)
}
