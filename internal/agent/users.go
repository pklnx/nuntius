package agent

import (
	"io"
	"strconv"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/vmail"
)

// userLine renders the fixed interface from an already shared-validated user:
// no password (every direct login is refused; master logins work), uid and
// gid vmail.ID, no home (Dovecot takes it from mail_home) and the quota
// (pklnx/nuntius#40, design 10).
func userLine(dst []byte, u desiredstate.User) []byte {
	dst = append(dst, u.Address...)
	dst = append(dst, "::"...)
	dst = strconv.AppendInt(dst, vmail.ID, 10)
	dst = append(dst, ':')
	dst = strconv.AppendInt(dst, vmail.ID, 10)
	dst = append(dst, "::::userdb_quota_storage_size="...)
	dst = strconv.AppendInt(dst, u.Quota, 10)
	return append(dst, '\n')
}

// usersReader retains only one bounded rendered row, not a second full users
// projection. The typed users remain owned by the validated store payload.
type usersReader struct {
	users []desiredstate.User
	row   [512]byte
	left  []byte
}

func (r *usersReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.left) == 0 {
		if len(r.users) == 0 {
			return 0, io.EOF
		}
		r.left = userLine(r.row[:0], r.users[0])
		r.users = r.users[1:]
	}
	n := copy(p, r.left)
	r.left = r.left[n:]
	return n, nil
}

func (a *Agent) stageUsers(users []desiredstate.User) error {
	var row [512]byte
	size := 0
	for _, u := range users {
		size += len(userLine(row[:0], u))
		if size > 8<<20 {
			return ErrPublication
		}
	}
	if a.staging.WriteFrom("store-users", &usersReader{users: users}, size, 0600) != nil {
		return ErrPublication
	}
	return nil
}
