package store_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/db"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Inventory the transaction entry points, including deliberate exclusions. A
// new entry point must be classified here and given a behavioral test; this is
// not a claim that arbitrary external SQL writers participate in publication.
func TestDesiredWriterEntryPointInventory(t *testing.T) {
	// TLSState/TLSDelivery/WalkSecrets/OptionalSecrets/TLSObservations/TLSAhead/Ahead/Silent and purpose
	// checks are bounded reads. AlignTLSContent raises only T, under 9801.
	// ConfigureTLS/ImportTLS/RenewTLS/RaiseTLSAfterRestore and TLSWorkerSession serialize through tlsWrite's9801
	// boundary but intentionally do not dirty G: TestPublicTLSKeepsRealBasePublication.
	// direct is for what no server gets: TestBansAndTheGeneration and
	// TestRefusedMailsAndTheGeneration and TestReleaseAndTheGeneration and TestAdminsAndTheGeneration and TestLoginsAndTheGeneration. The other writers of refused mails are
	// no actions of the operator.
	// TLS fences/rollback/cancellation have dedicated state-preservation tests.
	want := map[string][]string{
		"write": {"AddAlias", "AddMailbox", "ConfigureServer", "CreateAliasDomain", "CreateDomain", "CreateGroup", "CreateMailbox", "CreateSendAs", "CreateServer", "CreateStore", "PKIWrite", "PKIWriteChanged", "RenameGroup", "SetDomainActive", "SetSendAsActive", "SetServerRoles", "SetStoreRouting", "SetStoreState", "UpdateAlias", "UpdateAliasDomain", "UpdateMailbox",
			"ActivateDKIMKey", "AddDKIMKey", "AddFilterRole", "AddTrustedSender", "AllowNetwork", "DisallowNetwork", "RemoveFilterRole", "RemoveTrustedSender", "RehashMailbox", "RetireDKIMKey", "RotateSRSKey", "SetMailName", "SetSending", "SetSendingLimits"},
		"BeginTx": {"AgentTransaction", "AlignTLSContent", "CreateSecrets", "PKITransaction", "PublicationTransaction", "TLSDelivery", "WalkSecrets", "WithHashLock", "tlsState", "tlsWrite", "audited",
			"DeleteRefusedMails", "ReserveRefusedMail"},
		"direct":   {"AddAdmin", "BanWebClient", "LogInAdmin", "LogInUser", "SetUpAdmin", "RemoveAdmin", "ResetAdmin", "SetWebNames", "DeleteRefusedMailsByID", "LogRefusedMails", "OrderRelease", "RemoveBan", "SetRefusedMailDays"},
		"audited":  {"direct", "write"},
		"Query":    {"OptionalSecrets", "Secrets", "TLSObservations", "WalkRefusedMails", "WalkSecrets"},
		"QueryRow": {"AlignTLSContent", "DesiredPublication", "InstallMasterHash", "Keyring", "LockTLSWorker", "MasterHash", "Ping", "Secrets", "Silent"},
		"Exec":     {"ConfigureTLS", "CreateSecrets", "Failed", "ImportTLS", "InstallMasterHash", "Issued", "ListenCRL", "ListenDesiredState", "LockSecrets", "Ordered", "RaiseTLSAfterRestore", "RenewTLS", "Select", "SetLastExport", "VacuumRefusedMails", "exec"},
	}
	got := map[string][]string{}
	entries, err := os.ReadDir(".")
	must(t, err)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		must(t, err)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// tlsState and tlsWrite take the connection of either session.
			if fn.Recv == nil {
				if fn.Name.Name == "tlsState" || fn.Name.Name == "tlsWrite" {
					got["BeginTx"] = append(got["BeginTx"], fn.Name.Name)
				}
				continue
			}
			// Connection lifecycle/migration setup is reviewed separately. PKITx is
			// deliberately usable only inside a classified transaction callback.
			if fn.Name.Name == "Close" || fn.Name.Name == "withMigrations" {
				continue
			}
			recv, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			typ, ok := recv.X.(*ast.Ident)
			if !ok || (typ.Name != "Store" && typ.Name != "SecretsSession" && typ.Name != "TLSWorkerSession") {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if _, tracked := want[sel.Sel.Name]; tracked && !slices.Contains(got[sel.Sel.Name], fn.Name.Name) {
					got[sel.Sel.Name] = append(got[sel.Sel.Name], fn.Name.Name)
				}
				return true
			})
		}
	}
	for operation, names := range want {
		slices.Sort(names)
		slices.Sort(got[operation])
		if !slices.Equal(names, got[operation]) {
			t.Errorf("unreviewed %s entry points: got %v, want %v", operation, got[operation], names)
		}
	}
	// Classify every mutating sqlc statement as source data, atomic audit,
	// excluded retention or agent reports. SELECT ... FOR UPDATE is a lock, not a mutation.
	queryWant := strings.Fields(`InsertGroup RenameGroup InsertDomain SetDomainActive InsertAliasDomain UpdateAliasDomain
        InsertServer SetServerRoles InsertStore SetStoreState SetStoreRouting InsertMailbox UpdateMailbox
        InsertAlias SetAliasActive InsertAliasTarget DeleteAliasTarget InsertSendAs SetSendAsActive
        SetServerRemoved SetServerJoined InsertCertificate RevokeServerCertificates RevokeFilterCertificates UpsertCRL InsertJoinToken InvalidateServerTokens MarkJoinTokenUsed
        DirtyDesiredState SetDesiredServerConfig InsertAudit PurgeAudit
        RaisePublicTLS RaisePublicTLSForRemovedServer
        InsertMailSecret InsertDKIMKey ReplaceDKIMKey ActivateDKIMKey DeleteDKIMKey DeleteDKIMSecret SetDomainSending SetAliasDomainSending
        SetMailName SetSendingLimits InsertTrustedSender DeleteTrustedSender DeleteSRSKeysBefore SetFilterGate ClearFilterGate
        InsertExternalTarget DeleteExternalTarget
        RecordAgentRelease UpsertMailStatus
        InsertBanAllowed DeleteBanAllowed InsertBan PurgeBans LiftBansOf LiftBansInside
        InsertRefusedMail InsertRefusedMailPiece FinishRefusedMail FailUnfinishedRefusedMails SetRefusedMailDays DeleteRefusedMails DeleteRefusedMail DropCopies
        OrderRelease EndReleasesOfClosedMailboxes ClaimReleases MarkLastPiece EndTry FailReleasesOfMail
        SetWebNames InsertAdmin DeleteAdmin ClearAdminPassword ReplaceAdminLink DeletePasskeysOfAdmin DeleteSessionsOfAdmin
        DeleteAdminPasskeys DeleteAdminLinks DeleteAdminSessions DeleteUserSessions
        TakeAdminCode InsertAdminSession UseAdminSession DeleteAdminSession DeleteOldAdminSessions UseAdminLink SetAdminPassword InsertWebBan
        InsertUserSession UseUserSession DeleteUserSession DeleteOldUserSessions ReplaceMailboxHash
        DeleteAgentStatus DeleteAgentRoleStatus`) // reports, no source data: part of the source write of a rejoin or a role that goes
	var queryGot []string
	files, err := filepath.Glob("queries/*.sql")
	must(t, err)
	names := regexp.MustCompile(`(?m)^-- name: (\w+) :\w+`)
	writes := regexp.MustCompile(`(?m)^\s*(INSERT INTO|UPDATE|DELETE FROM)\s+`)
	for _, file := range files {
		raw, err := os.ReadFile(file)
		must(t, err)
		matches := names.FindAllSubmatchIndex(raw, -1)
		for i, m := range matches {
			end := len(raw)
			if i+1 < len(matches) {
				end = matches[i+1][0]
			}
			if writes.Match(raw[m[1]:end]) {
				queryGot = append(queryGot, string(raw[m[2]:m[3]]))
			}
		}
	}
	slices.Sort(queryWant)
	slices.Sort(queryGot)
	if !slices.Equal(queryWant, queryGot) {
		t.Errorf("unclassified SQL source/audit mutation: got %v, want %v", queryGot, queryWant)
	}
}

// A complete small-fixture snapshot catches partial business-row/audit/revision
// commits, including a callback which changes rows before eventually failing.
func desiredWriterSnapshot(t *testing.T, d *testDB) string {
	t.Helper()
	tables := []string{"desired_state_head", "customer_groups", "domains", "alias_domains", "servers", "stores", "mailboxes", "aliases", "alias_targets", "send_as", "audit_log", "secret_keyring", "control_secrets", "anchor_crls", "certificates", "join_tokens",
		"dkim_keys", "mail_settings", "trusted_senders", "alias_external_targets", "server_desired_config"}
	parts := make([]string, 0, len(tables)*2)
	for _, table := range tables {
		parts = append(parts, "'"+table+"'", "(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM "+table+" r)")
	}
	var state string
	must(t, d.conn.QueryRow(context.Background(), "SELECT jsonb_build_object("+strings.Join(parts, ",")+")::text").Scan(&state))
	return state
}

func desiredWriterCounts(t *testing.T, d *testDB) [2]int64 {
	t.Helper()
	var n [2]int64
	must(t, d.conn.QueryRow(context.Background(), `SELECT data_revision,(SELECT count(*) FROM audit_log) FROM desired_state_head WHERE id`).Scan(&n[0], &n[1]))
	return n
}

// reportHealthy makes the source clean at the next G and stores the healthy
// report of the server's store at that G, as control would.
func reportHealthy(t *testing.T, d *testDB, server string) {
	t.Helper()
	exec(t, d.conn, `UPDATE desired_state_head SET generation=generation+1,published_revision=data_revision,published_at=now()`)
	exec(t, d.conn, `INSERT INTO agent_status(server_id,role,received_at,generation,successful_generation,healthy,error_code,digest)
 SELECT s.id,'store',now(),h.generation,h.generation,true,'',decode(repeat('00',32),'hex') FROM servers s,desired_state_head h WHERE s.name=$1`, server)
	exec(t, d.conn, `INSERT INTO agent_component_status(server_id,role,component,written_generation,applied_generation,local_counter,digest,healthy)
 SELECT s.id,'store',c,h.generation,h.generation,1,decode(repeat('00',32),'hex'),true FROM servers s,desired_state_head h,unnest(ARRAY['store-gate','dovecot']) c WHERE s.name=$1`, server)
}

// activateStore is the agent API's activation without its certificate check.
func activateStore(ctx context.Context, d *testDB, server string) error {
	return d.st.PKIWriteChanged(ctx, "store.activate", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, bool, error) {
		sv, err := tx.LockServer(ctx, server, true)
		if err != nil {
			return "", nil, false, err
		}
		_, cause, err := tx.ActivateStore(ctx, sv.ID, 64)
		if err == nil && cause != "" {
			err = errors.New(cause)
		}
		return server, nil, true, err
	})
}

func TestDesiredWriterCategoryAtomicity(t *testing.T) {
	addr := func(local string) store.Address { return store.Address{LocalPart: local, Domain: "example.org"} }
	configured := store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.2"), Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	cases := []struct {
		name string
		run  func(context.Context, *testDB, fixture) error
	}{
		{"group-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateGroup(ctx, "new-group")
			return err
		}},
		{"group-rename", func(ctx context.Context, d *testDB, _ fixture) error { return d.st.RenameGroup(ctx, "acme", "renamed") }},
		{"domain-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateDomain(ctx, "new.example", "acme")
			return err
		}},
		{"domain-state", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.SetDomainActive(ctx, "example.org", false)
		}},
		{"alias-domain-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateAliasDomain(ctx, "alias.example", "example.org")
			return err
		}},
		{"alias-domain-target", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.UpdateAliasDomain(ctx, "example.info", store.AliasDomainChange{Domain: ptr("example.net")})
		}},
		{"mailbox-create", func(ctx context.Context, d *testDB, f fixture) error {
			_, err := d.st.CreateMailbox(ctx, store.NewMailbox{Address: addr("new"), PasswordHash: testHash, StoreID: f.active})
			return err
		}},
		{"mailbox-placement", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.AddMailbox(ctx, store.AddMailboxRequest{Address: addr("placed"), PasswordHash: testHash})
			return err
		}},
		{"mailbox-state-quota", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.UpdateMailbox(ctx, addr("alice"), store.MailboxChange{State: ptr(store.MailboxDisabled), QuotaBytes: ptr(int64(123))})
		}},
		{"mailbox-rehash", func(ctx context.Context, d *testDB, f fixture) error {
			return d.st.RehashMailbox(ctx, store.UserPassword{Mailbox: f.alice, Address: addr("alice"), Hash: testHash}, testHash+"A")
		}},
		{"alias-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateAlias(ctx, addr("new-alias"), []store.Address{addr("alice")})
			return err
		}},
		{"alias-target-replace", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.UpdateAlias(ctx, addr("sales"), store.AliasChange{Add: []store.Address{addr("carol")}, Remove: []store.Address{addr("alice")}})
		}},
		{"alias-external", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.AddAlias(ctx, store.NewAlias{Address: store.Address{LocalPart: "team", Domain: "example.net"}, External: []string{"a@b.example"}})
			return err
		}},
		{"alias-state", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.UpdateAlias(ctx, addr("sales"), store.AliasChange{Active: ptr(false)})
		}},
		{"send-as-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateSendAs(ctx, addr("carol"), store.Address{Domain: "example.net"})
			return err
		}},
		{"send-as-state", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.SetSendAsActive(ctx, addr("alice"), store.Address{Domain: "example.net"}, false)
		}},
		{"server-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateServer(ctx, "new-server", []string{"edge"})
			return err
		}},
		{"server-roles", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.SetServerRoles(ctx, "srv2", []string{"edge", "store"})
		}},
		{"store-create", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.CreateStore(ctx, store.NewStore{Server: "srv4", GateName: "new.store.nuntius.internal"})
			return err
		}},
		{"store-state", func(ctx context.Context, d *testDB, f fixture) error {
			return d.st.SetStoreState(ctx, f.activeGate, store.StoreJoining)
		}},
		{"store-routing", func(ctx context.Context, d *testDB, f fixture) error {
			return d.st.SetStoreRouting(ctx, f.joiningGate, store.GateRouting{EgressPort: 20000})
		}},
		{"active-store-address", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.ConfigureServer(ctx, "srv4", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.3"), Mesh: configured.Mesh})
		}},
		{"store-activation", func(ctx context.Context, d *testDB, _ fixture) error { return activateStore(ctx, d, "srv4") }},
		{"dkim-add", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.AddDKIMKey(ctx, "example.org", "next", fakeSeal)
			return err
		}},
		{"dkim-activate", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.ActivateDKIMKey(ctx, "example.net", "made", time.Now())
			return err
		}},
		{"dkim-retire", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.RetireDKIMKey(ctx, "example.net", "made", false, time.Now())
			return err
		}},
		{"domain-sending", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.SetSending(ctx, "example.org", true)
			return err
		}},
		{"sending-limits", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.SetSendingLimits(ctx, store.SendingLimits{EdgeHour: 3000})
			return err
		}},
		{"mailbox-limits", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.UpdateMailbox(ctx, addr("alice"), store.MailboxChange{LimitHour: ptr(int32(5))})
		}},
		{"mail-name", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.SetMailName(ctx, "mail.example.org")
			return err
		}},
		{"trusted-sender-add", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.AddTrustedSender(ctx, store.TrustedSender{Domain: "example.net", Network: netip.MustParsePrefix("192.0.2.0/24")})
		}},
		{"trusted-sender-remove", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.RemoveTrustedSender(ctx, store.TrustedSender{Domain: "example.org", Network: netip.MustParsePrefix("192.0.2.0/24")})
		}},
		{"srs-rotate", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.RotateSRSKey(ctx, true, time.Now(), fakeSRS)
		}},
		{"filter-role", func(ctx context.Context, d *testDB, _ fixture) error {
			_, _, err := d.st.AddFilterRole(ctx, "srv2")
			return err
		}},
		{"filter-role-remove", func(ctx context.Context, d *testDB, _ fixture) error {
			_, err := d.st.RemoveFilterRole(ctx, "srv4", revokeNothing)
			return err
		}},
		{"filter-gate", func(ctx context.Context, d *testDB, _ fixture) error {
			return d.st.ConfigureServer(ctx, "srv4", store.DesiredConfig{FilterIPv4: netip.MustParseAddr("10.20.0.9"), Mesh: configured.Mesh})
		}},
		{"pki-audited", func(ctx context.Context, d *testDB, f fixture) error {
			return d.st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
				return "srv2", nil, tx.SetServerJoined(ctx, f.srv2, time.Now())
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDB(t)
			f := seed(t, d)
			prepareSending(t, d)
			if tc.name == "active-store-address" {
				must(t, d.st.ConfigureServer(context.Background(), "srv4", configured))
				must(t, d.st.SetStoreState(context.Background(), "srv4.store.nuntius.internal", store.StoreActive))
			}
			if tc.name == "store-activation" {
				must(t, d.st.ConfigureServer(context.Background(), "srv4", configured))
				reportHealthy(t, d, "srv4")
			}
			before, counts := desiredWriterSnapshot(t, d), desiredWriterCounts(t, d)
			notifications := connect(t, d.url)
			exec(t, notifications, "LISTEN nuntius_desired_state; LISTEN desired_writer_barrier")
			nextNotification := func(want string) {
				t.Helper()
				wait, stop := context.WithTimeout(context.Background(), testwait.Limit(t))
				defer stop()
				n, err := notifications.WaitForNotification(wait)
				must(t, err)
				if n.Channel != want {
					t.Fatalf("notification %s, want %s", n.Channel, want)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reached := false
			err := tc.run(store.WithBeforeCommit(ctx, func() { reached = true; cancel() }), d, f)
			if !reached || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancel after staging: reached=%v err=%v", reached, err)
			}
			if desiredWriterSnapshot(t, d) != before {
				t.Fatal("canceled commit leaked source, revision or audit")
			}
			exec(t, d.conn, "NOTIFY desired_writer_barrier")
			nextNotification("desired_writer_barrier")
			reached = false
			must(t, tc.run(store.WithBeforeCommit(context.Background(), func() {
				reached = true
				if desiredWriterSnapshot(t, d) != before {
					t.Fatal("uncommitted source/revision/audit visible on separate connection")
				}
			}), d, f))
			if !reached {
				t.Fatal("write bypassed transaction seam")
			}
			if got := desiredWriterCounts(t, d); got != [2]int64{counts[0] + 1, counts[1] + 1} {
				t.Fatalf("successful write not atomically dirty+audited: %v -> %v", counts, got)
			}
			if desiredWriterSnapshot(t, d) == before {
				t.Fatal("write made no durable change")
			}
			nextNotification(store.DesiredStateChannel)
		})
	}
}

func TestDesiredUnauditedWriterRollbackAndExclusions(t *testing.T) {
	for _, kind := range []string{"pki-transaction", "bootstrap"} {
		t.Run(kind, func(t *testing.T) {
			d := newTestDB(t)
			ctx := context.Background()
			ss, err := d.st.LockSecrets(ctx, true, shortTimeout)
			must(t, err)
			defer ss.Close(context.Background())
			fail := errors.New("synthetic interruption after material write")
			key := store.KeyringRow{KEKID: make([]byte, 16), DeploymentID: make([]byte, 16)}
			run := func(stop bool) error {
				if kind == "bootstrap" {
					return ss.CreateSecrets(ctx, key, []store.SecretRow{{Name: "store-master", Version: 1, KEKID: key.KEKID, Sealed: make([]byte, 28)}}, func() error {
						if stop {
							return fail
						}
						return nil
					})
				}
				return d.st.PKITransaction(ctx, func(ctx context.Context, tx *store.PKITx) error {
					if err := tx.LockCRL(ctx); err != nil {
						return err
					}
					at := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
					if err := tx.UpsertCRL(ctx, store.CRLRow{Anchor: "agent", Number: 1, ThisUpdate: at, NextUpdate: at.Add(7 * 24 * time.Hour), DER: []byte("synthetic-row-not-a-signed-list")}); err != nil {
						return err
					}
					if stop {
						return fail
					}
					return nil
				})
			}
			before := desiredWriterSnapshot(t, d)
			if err := run(true); !errors.Is(err, fail) {
				t.Fatalf("interruption: %v", err)
			}
			if desiredWriterSnapshot(t, d) != before {
				t.Fatal("interruption committed partial material/revision")
			}
			listener, err := d.st.ListenDesiredState(ctx)
			must(t, err)
			defer listener.Close(context.Background())
			counts := desiredWriterCounts(t, d)
			must(t, run(false))
			if got := desiredWriterCounts(t, d); got != [2]int64{counts[0] + 1, counts[1]} {
				t.Fatalf("standalone mutation revision/audit: %v -> %v", counts, got)
			}
			wait, cancel := context.WithTimeout(ctx, testwait.Limit(t))
			defer cancel()
			must(t, listener.Wait(wait))
			if kind == "bootstrap" {
				counts = desiredWriterCounts(t, d)
				at := time.Now().UTC().Truncate(time.Microsecond)
				must(t, ss.SetLastExport(ctx, at))
				got, err := ss.Keyring(ctx)
				must(t, err)
				if got.LastExportAt == nil || !got.LastExportAt.Equal(at) {
					t.Fatal("export metadata not persisted")
				}
				if desiredWriterCounts(t, d) != counts {
					t.Fatal("export metadata dirtied/audited desired state")
				}
			}
			exec(t, d.conn, `INSERT INTO audit_log(actor,action,object,details,at) VALUES('cli','fixture.old','old','{}',now()-interval '31 days')`)
			counts = desiredWriterCounts(t, d)
			must(t, db.New(d.conn).PurgeAudit(ctx))
			if got := desiredWriterCounts(t, d); got != [2]int64{counts[0], counts[1] - 1} {
				t.Fatalf("pure purge invalidated desired state: %v -> %v", counts, got)
			}
		})
	}
}

func TestDesiredWritersLockBeforeBusinessRowsAndCRL(t *testing.T) {
	for _, kind := range []string{"ordinary", "active-store-address", "store-activation", "pki-audited", "pki-transaction", "bootstrap"} {
		t.Run(kind, func(t *testing.T) {
			d := newTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			_, err := d.st.CreateServer(ctx, "edge-one", []string{"edge"})
			must(t, err)
			configured := store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.2"), Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
			if kind == "active-store-address" || kind == "store-activation" {
				_, err := d.st.CreateServer(ctx, "store-one", []string{"store"})
				must(t, err)
				must(t, d.st.ConfigureServer(ctx, "store-one", configured))
			}
			if kind == "store-activation" {
				reportHealthy(t, d, "store-one")
			}
			if kind == "active-store-address" {
				must(t, d.st.SetStoreState(ctx, activeGate, store.StoreActive))
			}
			ss, err := d.st.LockSecrets(ctx, true, shortTimeout)
			must(t, err)
			defer ss.Close(context.Background())
			release := holdLock(t, d, store.LockClassDesiredState, "0")
			defer release()
			done := make(chan error, 1)
			go func() {
				switch kind {
				case "ordinary":
					done <- d.st.SetServerRoles(ctx, "edge-one", []string{"edge", "store"})
				case "active-store-address":
					configured.StoreIPv4 = netip.MustParseAddr("10.20.0.3")
					done <- d.st.ConfigureServer(ctx, "store-one", configured)
				case "store-activation":
					done <- activateStore(ctx, d, "store-one")
				case "pki-audited":
					done <- d.st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
						sv, err := tx.LockServer(ctx, "edge-one", true)
						if err != nil {
							return "", nil, err
						}
						if err := tx.LockCRL(ctx); err != nil {
							return "", nil, err
						}
						return "edge-one", nil, tx.SetServerJoined(ctx, sv.ID, time.Now())
					})
				case "pki-transaction":
					done <- d.st.PKITransaction(ctx, func(ctx context.Context, tx *store.PKITx) error { return tx.LockCRL(ctx) })
				case "bootstrap":
					done <- ss.CreateSecrets(ctx, store.KeyringRow{KEKID: make([]byte, 16), DeploymentID: make([]byte, 16)}, nil, nil)
				}
			}()
			storetest.WaitFor(t, d.conn, done, "writer waiting first for 9801", storetest.AdvisoryWaitQuery, int64(store.LockClassDesiredState))
			var bad int
			must(t, d.conn.QueryRow(ctx, `WITH waiter AS (SELECT pid FROM pg_locks WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))
   SELECT count(*) FROM pg_locks l JOIN waiter w USING(pid) WHERE l.granted AND ((l.locktype='advisory' AND l.classid NOT IN (9801,$1)) OR (l.locktype='relation' AND l.mode IN ('RowShareLock','RowExclusiveLock')))`, store.LockClassBootstrap).Scan(&bad))
			if bad != 0 {
				t.Fatalf("writer acquired %d business-row/table/CRL locks before 9801", bad)
			}
			release()
			must(t, result(t, fmt.Sprintf("%s after source unlock", kind), done))
		})
	}
}
