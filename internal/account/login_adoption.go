package account

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"time"
)

var ErrLoginChanged = errors.New("account ownership changed during login; restart login")

// LoginSnapshot pins the pre-browser document and raw credentials. It is never
// serialized. Metadata migration finishes before capture; no refresh, upsert or
// new identity happens at capture.
type LoginSnapshot struct {
	server, selection, targetID string
	raw                         []byte
	present                     bool
	profiles                    []Profile
	credentials                 map[string][]byte
}

func (s *LoginSnapshot) Close() {
	clear(s.raw)
	for _, b := range s.credentials {
		clear(b)
	}
}
func (s *LoginSnapshot) Candidates() []Profile { return append([]Profile(nil), s.profiles...) }
func (s *LoginSnapshot) TargetID() string      { return s.targetID }
func (m Manager) CaptureLogin(server, alias string) (*LoginSnapshot, error) {
	server, e := validateServer(server)
	if e != nil {
		return nil, e
	}
	alias = strings.TrimSpace(alias)
	if alias != "" && !validAlias(alias) {
		return nil, ErrLoginChanged
	}
	unlock, e := m.Profiles.lockSession()
	if e != nil {
		return nil, e
	}
	defer unlock()
	doc, e := m.Profiles.loadUnlocked()
	if e != nil {
		return nil, e
	}
	raw, e := readProfileDocument(m.Profiles.path)
	present := e == nil
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	s := &LoginSnapshot{server: server, selection: m.Profiles.selection, raw: append([]byte(nil), raw...), present: present, credentials: map[string][]byte{}}
	for _, p := range doc.Profiles {
		if p.Server != server {
			continue
		}
		b, e := readStoredCredential(m.Tokens, p.ID)
		if e != nil {
			s.Close()
			return nil, ErrLoginChanged
		}
		if _, e = decodeCredential(b); e != nil {
			s.Close()
			return nil, ErrLoginChanged
		}
		s.profiles = append(s.profiles, p)
		s.credentials[p.ID] = append([]byte(nil), b...)
	}
	if m.Profiles.selection != "" {
		p, e := m.Profiles.resolveDocument(doc, m.Profiles.selection)
		if e != nil || p.Server != server {
			s.Close()
			return nil, ErrLoginChanged
		}
		s.targetID = p.ID
	} else if alias != "" {
		for _, p := range doc.Profiles {
			if strings.EqualFold(p.Alias, alias) {
				if p.Server != server {
					s.Close()
					return nil, ErrLoginChanged
				}
				s.targetID = p.ID
			}
		}
	} else {
		p, e := m.Profiles.resolveDocument(doc, "")
		if e == nil && p.Server == server {
			s.targetID = p.ID
		} else if errors.Is(e, ErrAmbiguousProfile) {
			s.Close()
			return nil, e
		}
	}
	return s, nil
}
func (m Manager) loginUnchanged(s *LoginSnapshot) bool {
	if s == nil || s.selection != m.Profiles.selection {
		return false
	}
	raw, e := readProfileDocument(m.Profiles.path)
	if s.present {
		if e != nil || !bytes.Equal(raw, s.raw) {
			return false
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return false
	}
	for id, expected := range s.credentials {
		b, e := readStoredCredential(m.Tokens, id)
		if e != nil || !bytes.Equal(b, expected) {
			return false
		}
	}
	return true
}

// AdoptLogin holds the existing cross-process session lock through validation,
// retained binding and commit. Logout/removal that completed during browser I/O
// wins; this callback cannot recreate it. Verify must never create device state.
func (m Manager) AdoptLogin(ctx context.Context, s *LoginSnapshot, r LoginResult, alias string, now time.Time, verify func(context.Context, Profile) error) (Profile, error) {
	if ctx.Err() != nil {
		return Profile{}, ctx.Err()
	}
	unlock, e := m.Profiles.lockSession()
	if e != nil {
		return Profile{}, e
	}
	defer unlock()
	if ctx.Err() != nil || !m.loginUnchanged(s) || r.Server != s.server || !r.ExpiresAt.After(now) {
		return Profile{}, ErrLoginChanged
	}
	var retained *Profile
	for i := range s.profiles {
		p := &s.profiles[i]
		if p.UserID == r.UserID {
			if retained != nil {
				return Profile{}, ErrLoginChanged
			}
			retained = p
		}
	}
	if s.targetID != "" && (retained == nil || retained.ID != s.targetID) {
		return Profile{}, ErrLoginChanged
	}
	if retained != nil {
		if retained.OrganizationID != r.OrganizationID || verify == nil {
			return Profile{}, ErrLoginChanged
		}
		candidate := *retained
		candidate.ExpiresAt = r.ExpiresAt
		if e = verify(ctx, candidate); e != nil {
			return Profile{}, e
		}
		if alias == "" {
			alias = retained.Alias
		}
	}
	if ctx.Err() != nil || !m.loginUnchanged(s) {
		return Profile{}, ErrLoginChanged
	}
	credential, e := encodeCredential(r.AccessToken, r.RefreshToken, r.RefreshExpiresAt)
	if e != nil {
		return Profile{}, e
	}
	defer clear(credential)
	return m.storeSessionUnlocked(r.Server, r.Provider, alias, credential, r.UserID, r.OrganizationID, r.ExpiresAt, now)
}
