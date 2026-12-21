// Package siwc manages a single owner's Sign in with ChatGPT credentials.
package siwc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	stateVersion   = 1
	maxStateBytes  = 256 << 10
	refreshWindow  = time.Minute
	refreshTimeout = 20 * time.Second
)

var (
	ErrLoginRequired      = errors.New("sign in with ChatGPT and import the new credentials")
	ErrRefreshUnavailable = errors.New("ChatGPT credentials cannot refresh yet")
)

// Store reads the credential file under a lock shared by the server and CLI.
type Store struct {
	path  string
	oauth oauthClient
	now   func() time.Time
}

type state struct {
	Version      int           `json:"version"`
	HostID       string        `json:"ext_agent_host_id"`
	Registration *registration `json:"registration,omitempty"`
}

type registration struct {
	ClientID     string    `json:"client_id"`
	Subject      string    `json:"subject"`
	AuthorizedAt time.Time `json:"authorized_at"`
	Grant        *grant    `json:"grant,omitempty"`
}

type grant struct {
	AccessToken     string    `json:"access_token"`
	RefreshToken    string    `json:"refresh_token"`
	IDToken         string    `json:"id_token"`
	Scopes          []string  `json:"scopes"`
	SavedAt         time.Time `json:"saved_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	EarliestRefresh time.Time `json:"earliest_refresh_at,omitempty"`
	Rejected        bool      `json:"access_rejected,omitempty"`
}

func NewStore(path string) *Store {
	return &Store{path: path, oauth: openAIOAuth(), now: time.Now}
}

// HostID returns the runtime's stable host ID, creating its private state file
// before the first authorization or credential import.
func HostID(ctx context.Context, statePath string) (string, error) {
	s := NewStore(statePath)
	var current state
	err := s.withLock(ctx, func() error {
		var err error
		current, err = s.prepareHost("")
		return err
	})
	if err != nil {
		return "", err
	}
	return current.HostID, nil
}

// AccessToken renews an expiring credential and commits its replacement before
// returning it. Files are read on every use so imports take effect immediately.
func (s *Store) AccessToken(ctx context.Context) (string, error) {
	var token string
	err := s.withLock(ctx, func() error {
		current, err := readState(s.path)
		if errors.Is(err, os.ErrNotExist) {
			return ErrLoginRequired
		}
		if err != nil {
			return err
		}
		entry := current.Registration
		if entry == nil || entry.Grant == nil {
			return ErrLoginRequired
		}
		now := s.now()
		g := entry.Grant
		if g.Rejected || !g.ExpiresAt.After(now.Add(refreshWindow)) {
			if g.EarliestRefresh.After(now) {
				if g.Rejected || !g.ExpiresAt.After(now) {
					return ErrRefreshUnavailable
				}
			} else if err := s.refresh(ctx, &current); err != nil {
				return err
			}
		}
		token = entry.Grant.AccessToken
		return nil
	})
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) refresh(ctx context.Context, current *state) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// A canceled inference must not discard a successful refresh-token rotation.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
	defer cancel()
	entry := current.Registration
	next, err := s.oauth.refresh(refreshCtx, entry, s.now)
	if errors.Is(err, ErrLoginRequired) {
		entry.Grant = nil
		if saveErr := writeState(s.path, *current); saveErr != nil {
			return saveErr
		}
	}
	if err != nil {
		return err
	}
	entry.Grant = next
	return writeState(s.path, *current)
}

// RejectToken makes a current credential ineligible for reuse after a 401.
// A response from a request that used an older token never changes newer state.
func (s *Store) RejectToken(ctx context.Context, accessToken string) error {
	return s.withLock(ctx, func() error {
		current, err := readState(s.path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry := current.Registration; entry != nil && entry.Grant != nil && entry.Grant.AccessToken == accessToken && !entry.Grant.Rejected {
			entry.Grant.Rejected = true
			return writeState(s.path, current)
		}
		return nil
	})
}

// Import installs credentials received through an operator-controlled channel.
// The destination keeps its own host ID and refreshes the imported grant locally.
func Import(ctx context.Context, statePath, hostID string, in io.Reader) error {
	s := NewStore(statePath)
	return s.importState(ctx, hostID, in)
}

func (s *Store) importState(ctx context.Context, hostID string, in io.Reader) error {
	imported, err := decodeState(in)
	if err != nil {
		return err
	}
	if imported.Registration == nil || imported.Registration.Grant == nil || imported.Registration.Grant.Rejected {
		return ErrLoginRequired
	}
	if hostID == imported.HostID {
		return errors.New("source and destination ChatGPT host IDs must differ")
	}
	return s.withLock(ctx, func() error {
		current, err := s.prepareHost(hostID)
		if err != nil {
			return err
		}
		if current.HostID == imported.HostID {
			return errors.New("source and destination ChatGPT host IDs must differ")
		}
		return s.saveRegistration(current, imported.Registration)
	})
}

func (s *Store) prepareHost(hostID string) (state, error) {
	current, err := readState(s.path)
	if err == nil {
		if hostID != "" && hostID != current.HostID {
			return state{}, errors.New("requested ChatGPT host ID differs from the stored host ID")
		}
		return current, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return state{}, err
	}
	if hostID == "" {
		hostID = newHostID()
	}
	if !validHostID(hostID) {
		return state{}, errors.New("ChatGPT host ID must be a UUIDv4 URN")
	}
	current = state{Version: stateVersion, HostID: hostID}
	return current, writeState(s.path, current)
}

func (s *Store) saveRegistration(current state, next *registration) error {
	if previous := current.Registration; previous != nil {
		if previous.Subject != next.Subject || previous.ClientID != next.ClientID {
			return errors.New("ChatGPT credentials do not match the registered account and client")
		}
		// Compare the authorization before comparing refresh times. A local sign-in
		// may supersede a grant whose refresh completed while the import was waiting.
		if previous.AuthorizedAt.After(next.AuthorizedAt) {
			return errors.New("newer ChatGPT authorization already exists")
		}
		if previous.AuthorizedAt.Equal(next.AuthorizedAt) {
			if previous.Grant == nil || previous.Grant.Rejected || previous.Grant.SavedAt.After(next.Grant.SavedAt) {
				return errors.New("the imported ChatGPT grant is superseded or rejected")
			}
		}
	}
	current.Registration = next
	return writeState(s.path, current)
}

func (s *Store) withLock(ctx context.Context, run func() error) error {
	if s.path == "" {
		return errors.New("ChatGPT credential file path is required")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create ChatGPT credential directory: %w", err)
	}
	lock, err := openPrivateFile(s.path+".lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_NONBLOCK)
	if err != nil {
		return fmt.Errorf("open ChatGPT credential lock: %w", err)
	}
	defer lock.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return run()
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			return fmt.Errorf("lock ChatGPT credentials: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func openPrivateFile(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o600 {
		return file, nil
	}
	file.Close()
	if err != nil {
		return nil, err
	}
	return nil, errors.New("expected an owner-only regular file with mode 0600")
}

func readState(path string) (state, error) {
	file, err := openPrivateFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return state{}, fmt.Errorf("open ChatGPT credentials: %w", err)
	}
	defer file.Close()
	return decodeState(file)
}

func decodeState(in io.Reader) (state, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxStateBytes+1))
	if err != nil {
		return state{}, errors.New("could not read ChatGPT credentials")
	}
	var current state
	if len(data) > maxStateBytes || json.Unmarshal(data, &current) != nil || current.Version != stateVersion || !validHostID(current.HostID) {
		return state{}, errors.New("invalid ChatGPT credential file")
	}
	if entry := current.Registration; entry != nil {
		if !validClientID(entry.ClientID) || strings.TrimSpace(entry.Subject) == "" || entry.AuthorizedAt.IsZero() {
			return state{}, errors.New("invalid ChatGPT registration")
		}
		if g := entry.Grant; g != nil && !g.valid() {
			return state{}, errors.New("invalid ChatGPT grant")
		}
	}
	return current, nil
}

func writeState(path string, current state) error {
	dirPath := filepath.Dir(path)
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("open ChatGPT credential directory: %w", err)
	}
	defer dir.Close()
	file, err := os.CreateTemp(dirPath, ".siwc-")
	if err != nil {
		return fmt.Errorf("create ChatGPT credential file: %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(current); err != nil {
		return fmt.Errorf("write ChatGPT credentials: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync ChatGPT credentials: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close ChatGPT credentials: %w", err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("replace ChatGPT credentials: %w", err)
	}
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync ChatGPT credential directory: %w", err)
	}
	return nil
}

func newHostID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func validHostID(hostID string) bool {
	id, ok := strings.CutPrefix(hostID, "urn:uuid:")
	if !ok || len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' || id[14] != '4' || !strings.ContainsRune("89abAB", rune(id[19])) {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	return err == nil && len(decoded) == 16
}
