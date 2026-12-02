package auth

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/toml"
)

// User is one web interface account.
type User struct {
	Name     string `toml:"name"`
	Password string `toml:"password"`
	TOTP     string `toml:"totp"` // empty = two-factor authentication off
	Role     string `toml:"role"` // "admin" (default) or "viewer"
}

// Roles.
const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"
)

// HasTOTP reports whether the user signs in with a second factor.
func (u User) HasTOTP() bool { return u.TOTP != "" }

// Viewer reports whether the user may only look, not change anything.
func (u User) Viewer() bool { return u.Role == RoleViewer }

// RoleName is the role for display.
func (u User) RoleName() string {
	if u.Viewer() {
		return RoleViewer
	}
	return RoleAdmin
}

type usersFile struct {
	User []User `toml:"user"`
}

var userNameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,31}$`)

// ValidUserName reports whether name is an acceptable account name.
func ValidUserName(name string) bool { return userNameRe.MatchString(name) }

// LoadUsers reads the users file. A missing file means no users.
func LoadUsers(path string) ([]User, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f usersFile
	if err := toml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, u := range f.User {
		if !ValidUserName(u.Name) || u.Password == "" || (u.Role != "" && u.Role != RoleAdmin && u.Role != RoleViewer) {
			return nil, fmt.Errorf("%s: invalid entry for user %q", path, u.Name)
		}
	}
	return f.User, nil
}

func quote(s string) string { return strconv.Quote(s) }

// SaveUsers writes the users file atomically (mode 0640; the web service
// group must be able to read it).
func SaveUsers(path string, users []User) error {
	var b bytes.Buffer
	b.WriteString(usersHeader(path))
	for _, u := range users {
		fmt.Fprintf(&b, "\n[[user]]\nname = %s\npassword = %s\n", quote(u.Name), quote(u.Password))
		if u.TOTP != "" {
			fmt.Fprintf(&b, "totp = %s\n", quote(u.TOTP))
		}
		if u.Viewer() {
			fmt.Fprintf(&b, "role = %s\n", quote(RoleViewer))
		}
	}
	return lists.WriteAtomic(path, b.Bytes(), 0o640)
}

// ErrUserExists is returned when adding a duplicate user.
var ErrUserExists = errors.New("user already exists")

// Find returns the user with name, if any.
func Find(users []User, name string) (User, bool) {
	for _, u := range users {
		if strings.EqualFold(u.Name, name) {
			return u, true
		}
	}
	return User{}, false
}

func usersHeader(path string) string {
	if strings.Contains(path, "central") {
		return "# MDShield central panel users. Manage with: mdshield central-user add|del|list\n"
	}
	return "# MDShield web interface users. Manage with: mdshield web-user add|del|list\n"
}
