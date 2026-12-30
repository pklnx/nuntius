package quarantine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/gatehttp"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	// Uploads is how many mails come in at once. Another one waits before it is
	// accepted, so it takes no memory. The store of an Intake has as many
	// connections, all its own.
	Uploads = 4
	// uploadTime is for one mail from the request to the answer. The control gate
	// ends a connection only after a wait for a place and this time
	// (quarantineLifetime in internal/gate).
	uploadTime = 30 * time.Second
	// answerTime is the end of uploadTime, when nothing is stored any more: the rest of
	// the mail is read, and the sender gets its answer also when the database is slow.
	answerTime = 5 * time.Second
	// LockWait is how long an upload waits for a lock: for that of an agent on the
	// row of its server, or for another upload that takes its place. It leaves some
	// of uploadTime, so the sender still gets an answer.
	LockWait = 20 * time.Second
	// maxLine is the longest line with the data about a mail. The filter sends the
	// first recipients only, and their number.
	maxLine = 64 << 10

	intakePort = 8083
	intakePath = "/quarantine/v1/mails"
)

// Upload is the line of JSON at the start of a request. The mail follows as it
// came, Size bytes. If Size is above the limit for a copy, nothing follows.
type Upload struct {
	Reason string `json:"reason"`
	Size   int64  `json:"size"`
	Details
}

// Intake takes refused mails from the filters, behind the control gate. Nobody can
// read anything through it: it has one route, and its answers are fixed words.
type Intake struct {
	Keeper *Keeper
	// Store must be a pool of its own, so that uploads never take a connection of
	// the agent API.
	Store *store.Store
	Keys  pki.AnchorKeys

	mu     sync.Mutex
	logged map[string]time.Time
}

// Start takes mails on every address of bind from the gate at peers until ctx
// ends (gatehttp.Start).
func (i *Intake) Start(ctx context.Context, bind, peers []netip.Addr) (<-chan error, error) {
	if i.Keeper.Cleaner == nil {
		return nil, errors.New("the intake needs the clean-up: without it broken uploads take the room of others")
	}
	// The gate uses one address, and the listener at the other one holds a place
	// while it waits.
	return gatehttp.Start(ctx, bind, peers, map[uint16]*gatehttp.Server{intakePort: i.server(Uploads + len(bind) - 1)})
}

func (i *Intake) server(places int) *gatehttp.Server {
	return &gatehttp.Server{
		Handler: i.handle, Places: make(chan struct{}, places), Proxy: true,
		MaxBody: maxLine + i.Keeper.Limits.Copy, ReadBuffer: 256 << 10, ReadTime: uploadTime, Time: uploadTime,
	}
}

// answer reads the rest of the request before it answers. If the connection closed
// with bytes that nobody has read, whoever still sends would get a reset and not see
// the answer.
func answer(w http.ResponseWriter, r *http.Request, status int, word string) {
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		status, word = http.StatusServiceUnavailable, "failed" // the mail did not come to its end
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, word+"\n")
}

func (i *Intake) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case !gatehttp.Plain(r):
		answer(w, r, http.StatusBadRequest, "invalid_request")
	case r.URL.Path != intakePath || r.URL.RawQuery != "":
		answer(w, r, http.StatusNotFound, "not_found")
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", http.MethodPost)
		answer(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	default:
		i.take(w, r)
	}
}

func (i *Intake) take(w http.ResponseWriter, r *http.Request) {
	server, err := i.authorize(r)
	if errors.Is(err, pki.ErrForbidden) {
		answer(w, r, http.StatusForbidden, "forbidden")
		return
	}
	if err != nil {
		i.failed(w, r, err)
		return
	}
	body := bufio.NewReaderSize(r.Body, maxLine)
	m, ok := i.data(r.ContentLength, body)
	if !ok {
		answer(w, r, http.StatusBadRequest, "invalid_request")
		return
	}
	m.ServerID = server
	ctx := r.Context()
	if end, ok := ctx.Deadline(); ok {
		var cancel func()
		ctx, cancel = context.WithDeadline(ctx, end.Add(-answerTime))
		defer cancel()
	}
	state, err := i.Keeper.Keep(ctx, m, body)
	switch {
	case errors.Is(err, store.ErrRefusedMailsFull):
		state = store.CopyFull
	case err != nil:
		i.failed(w, r, err)
		return
	case state == store.CopyFull:
		i.warn("there is no room for more copies of refused mail: only the data about new ones are kept; see `nuntius quarantine list`")
	}
	answer(w, r, http.StatusOK, state)
}

// data reads the line and checks it against the length of the body.
func (i *Intake) data(length int64, body *bufio.Reader) (Mail, bool) {
	line, err := body.ReadSlice('\n')
	if err != nil {
		return Mail{}, false
	}
	var u Upload
	// Wrong bytes become U+FFFD: rspamd passes a raw 8-bit subject on as it is.
	if json.Unmarshal(line, &u) != nil {
		return Mail{}, false
	}
	follows := u.Size
	if u.Size > i.Keeper.Limits.Copy {
		follows = 0
	}
	// The filter's test mail comes from no client, so nothing about it is kept.
	if u.Size < 0 || length-int64(len(line)) != follows || !u.Client.IsValid() || !slices.Contains(store.RefusedReasons, u.Reason) {
		return Mail{}, false
	}
	return Mail{Reason: u.Reason, Size: u.Size, Details: u.Details}, true
}

func (i *Intake) authorize(r *http.Request) (server int64, err error) {
	err = i.Store.AgentTransaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		sv, err := pki.CheckClient(ctx, tx.PKI, gatehttp.Peer(r), i.Keys.Anchor(pki.AnchorService), pki.PurposeFilter, i.Keeper.Now)
		if err == nil && !slices.Contains(sv.Roles, pki.RoleFilter) {
			err = pki.ErrForbidden
		}
		server = sv.ID
		return err
	})
	return server, err
}

func (i *Intake) failed(w http.ResponseWriter, r *http.Request, err error) {
	i.warn("no copy of a refused mail was kept; it was refused as before", "err", err)
	answer(w, r, http.StatusServiceUnavailable, "failed")
}

// warn logs msg at most once a minute.
func (i *Intake) warn(msg string, args ...any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.Keeper.Now()
	if last, ok := i.logged[msg]; ok && now.Sub(last) < time.Minute && !now.Before(last) {
		return
	}
	if i.logged == nil {
		i.logged = map[string]time.Time{}
	}
	i.logged[msg] = now
	i.Keeper.Log.Warn(msg, args...)
}
