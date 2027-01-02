// Package limits has no code. Its test keeps the table "Every limit" in
// docs/development/architecture.md the same as the files that set the limits.
package limits

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	compose         = "docker-compose.yml"
	edgeConf        = "deploy/edge/dovecot/dovecot.conf"
	storeConf       = "deploy/store/dovecot/dovecot.conf"
	replica         = "internal/edgereplica/format.go"
	counts          = "internal/store/limits.go"
	admission       = "internal/edge/admission.go"
	forwards        = "internal/edge/forward.go"
	gate            = "internal/gate/config.go"
	gateBuffers     = "internal/gate/buffers.go"
	postfixServices = "deploy/edge/postfix/master.cf"
	firewall        = "deploy/edge/egress.nft"
	sendingDefaults = "internal/store/migrations/00010_sending.sql"
	filterConf      = "deploy/filter/rspamd/rspamd.conf"
	gateLimits      = "internal/gate/limit.go"
	frontPlaces     = "internal/acmeresponder/places.go"
	frontPass       = "internal/acmeresponder/pass.go"
	largeMails      = "internal/gate/large.go"
	filterProof     = "internal/gate/probe.go"
	filterWay       = "internal/gate/filterway.go"
	intake          = "internal/quarantine/intake.go"
	copies          = "internal/quarantine/copy.go"
	releases        = "internal/store/refused_release.go"
	releasePass     = "internal/agent/refused.go"
	releaseLMTP     = "internal/agent/lmtp.go"
	pages           = "internal/webapi/attempts.go"
	pagesPlace      = "internal/webapi/place.go"
)

// constant is a Go constant or a setting at the start of a line.
func constant(name string) string { return `(?m)^\s*` + name + `\s*=\s*(\d+)` }

// seconds is a time in rspamd's configuration.
func seconds(name string) string { return `(?m)^\s*` + name + ` = (\d+)s;$` }

// processes is a service's process_limit in a dovecot.conf. It stands before
// the first inner block.
func processes(service string) string {
	return `(?m)^service ` + service + ` \{[^{}]*?^  process_limit = (\d+)$`
}

// connectionRate is the setting of one of Postfix's ports.
func connectionRate(service string) string {
	return `(?m)^` + service + ` .*(?:\n  -o .*)*\n  -o smtpd_client_connection_rate_limit=(\d+)$`
}

// sendingDefault is the default of a column.
func sendingDefault(column string) string {
	return `(?m)^\s*` + column + ` integer NOT NULL DEFAULT (\d+)$`
}

// login is the same for a login service, with the 64 connections per process
// that the table's 768, 256 and 1024 count with.
func login(service string) string {
	return `(?m)^service ` + service + ` \{[^{}]*?^  client_limit = 64\n  process_limit = (\d+)$`
}

// oneClient is the number of connections of one IPv4 address. The firewall test
// (scripts/egress-firewall-test.sh) wants the same for IPv6.
func oneClient(ports string) string {
	return `(?m)^\s*tcp dport ` + regexp.QuoteMeta(ports) + ` add @clients4 .* ct count over (\d+) \} counter reject`
}

// clientBuffer is the maximum, the third number, of the socket buffers of the two
// services that face the Internet.
func clientBuffer(key string) string { return `(?m)^  net\.ipv4\.` + key + `: \d+ \d+ (\d+)$` }

// sources says where each row's value is. The expression must match exactly
// once. The rows of the containers come from docker-compose.yml itself.
var sources = map[string]struct{ file, expr string }{
	"Mailboxes in one installation":                        {counts, constant("MaxMailboxes")},
	"Aliases in one installation":                          {counts, constant("MaxAliases")},
	"Targets of one alias":                                 {counts, constant("MaxTargets")},
	"Records in one installation":                          {counts, constant("MaxRecords")},
	"Active stores":                                        {replica, constant("MaxStores")},
	"Password checks at once":                              {admission, constant("cryptoWorkers")},
	"Password checks that wait":                            {admission, constant("maxQueuedPasswords")},
	"Password checks of one client":                        {admission, constant("maxSourcePasswords")},
	"Different wrong logins of one address before a ban":   {"internal/edge/bans.go", constant("banGuesses")},
	"The same after a good login":                          {"internal/edge/bans.go", constant("banGuessesKnown")},
	"Wrong logins remembered of one address":               {"internal/edge/bans.go", constant("maxWrongLogins")},
	"Addresses with remembered logins":                     {"internal/edge/bans.go", constant("maxGuessers")},
	"Bans of one edge at once":                             {"internal/banlist/banlist.go", constant("MaxOwn")},
	"Bans of all edges at once":                            {"internal/banlist/banlist.go", constant("MaxActive")},
	"Bans in one report of an edge":                        {"internal/banlist/banlist.go", constant("MaxReports")},
	"Networks that are never banned":                       {"internal/banlist/banlist.go", constant("MaxAllowed")},
	"Memory of one Argon2id check":                         {"internal/password/password.go", `(?m)^\s*argonMemory\s*=\s*(\d+) \* 1024 `},
	"Edge Dovecot: auth workers":                           {edgeConf, processes("auth-worker")},
	"`nuntius-edge`: login connections":                    {admission, constant("maxAuthConnections")},
	"`nuntius-edge`: login requests at once":               {admission, constant("maxAuthRequests")},
	"`nuntius-edge`: map connections":                      {"internal/edge/socketmap.go", constant("maxMapConnections")},
	"Edge Dovecot: IMAP login processes":                   {edgeConf, login("imap-login")},
	"Edge Dovecot: POP3 login processes":                   {edgeConf, login("pop3-login")},
	"Edge Dovecot: deliveries":                             {edgeConf, processes("lmtp")},
	"Edge gate: connections":                               {gate, `DefaultMaxConns = .*RoleEdge: (\d+)`},
	"Store gate: connections":                              {gate, `DefaultMaxConns = .*RoleStore: (\d+)`},
	"Control gate: connections":                            {gate, `DefaultMaxConns = .*RoleControl: (\d+)`},
	"Filter gate: connections":                             {gate, `DefaultMaxConns = .*RoleFilter: (\d+)`},
	"Filter gate: connections of one edge":                 {gateLimits, `(?m)^const filterServerConns = (\d+)$`},
	"Filter gate: seconds that a mail keeps its place":     {largeMails, `(?m)^\s*placeHold\s*= (\d+) \* time\.Second$`},
	"Edge gate: seconds between two tries of the filter":   {filterWay, `(?m)^\s*wayOpen\s*= (\d+) \* time\.Second$`},
	"Edge gate: connections for the filter":                {gateLimits, `(?m)^const filterConns = (\d+)$`},
	"Filter gate: size of a medium mail":                   {largeMails, `(?m)^\s*mediumMail\s*= (\d+) << 20$`},
	"Filter gate: size of a large mail":                    {largeMails, `(?m)^\s*largeMail\s*= (\d+) << 20$`},
	"Filter gate: medium mails at once":                    {largeMails, constant("mediumPlaces")},
	"Filter gate: large mails at once":                     {largeMails, constant("largePlaces")},
	"Filter gate: seconds that a mail waits for its place": {largeMails, `(?m)^\s*placeWait\s*= (\d+) \* time\.Second$`},
	"Filter gate: seconds between two test viruses":        {filterProof, `(?m)^\s*probeOpen\s*= (\d+) \* time\.Second$`},
	"Filter gate: seconds of a test virus":                 {filterProof, `(?m)^\s*probeLimit\s*= (\d+) \* time\.Second$`},
	"Gates: receive buffer, each side":                     {gateBuffers, `recvBuffer = (\d+) << 10`},
	"Gates: send buffer, each side":                        {gateBuffers, `sendBuffer = (\d+) << 10`},
	"Control: agent connections":                           {"internal/agentapi/service.go", `agentSlots: make\(chan struct\{\}, (\d+)\)`},
	"Filter gate: connections with copies of refused mail": {gateLimits, `(?m)^const copiesConns = (\d+)$`},
	"Filter: copies of refused mail that wait for control": {filterConf, constant("max_copies")},
	"Filter: bytes of these copies":                        {filterConf, constant("max_copies_size")},
	"Filter: seconds of one try to hand over a copy":       {filterConf, seconds("copy_timeout")},
	"Filter: seconds of all tries":                         {filterConf, seconds("copy_time")},
	"Control gate: connections with refused mail":          {gateLimits, `(?m)^const quarantineConns = (\d+)$`},
	"Control gate: seconds of one with refused mail":       {gateLimits, `(?m)^const quarantineLifetime = (\d+) \* time\.Second$`},
	"Control: refused mails that come in at once":          {intake, constant("Uploads")},
	"Control: seconds for one refused mail":                {intake, `(?m)^\s*uploadTime = (\d+) \* time\.Second$`},
	"Control: size of a copy of a refused mail":            {copies, `Copy: (\d+) << 20,`},
	"Control: all copies of refused mail":                  {copies, `Total: (\d+) << 30,`},
	"Control: deleted copies that are not free again yet":  {copies, `Dead: (\d+) << 20,`},
	"Control: refused mails in the list":                   {copies, `Mails: (\d+_\d+)\}`},
	"Control: mailboxes of one released mail":              {releases, constant("MaxReleaseMailboxes")},
	"Control: deliveries of released mail that are open":   {releases, constant("MaxOpenReleases")},
	"Control: minutes that a try belongs to an edge":       {releases, constant("ReleaseLease")},
	"Control: pieces of released mail at once":             {"internal/agentapi/service.go", `pieces: make\(chan struct\{\}, (\d+)\)`},
	"Agent: seconds to fetch a released mail":              {releasePass, constant("refusedFetch")},
	"Agent: seconds for a released mail and the answers":   {releaseLMTP, constant("lmtpMail")},
	"Agent: seconds for the answers of the stores":         {releaseLMTP, constant("lmtpLast")},
	"Front: connections passed on":                         {frontPlaces, constant("maxWeb")},
	"Front: connections that are not passed on":            {frontPlaces, constant("maxOpening")},
	"Front: connections of one client":                     {frontPlaces, constant("maxSource")},
	"Front: KiB of a first message":                        {"internal/acmeresponder/hello.go", `maxHello = (\d+) << 10`},
	"Front: seconds of a first message":                    {"internal/acmeresponder/responder.go", `connTimeout += (\d+) \* time\.Second`},
	"Front: seconds without a byte":                        {frontPass, `idleTimeout += (\d+) \* time\.Second`},
	"Front: seconds for the next hop to answer":            {frontPass, `nextTimeout += (\d+) \* time\.Second`},
	"Firewall file: IMAP connections of one client":        {firewall, oneClient("993")},
	"Firewall file: POP3 connections of one client":        {firewall, oneClient("995")},
	"Firewall file: one client on 25, 465 and 587":         {firewall, oneClient("{ 25, 465, 587 }")},
	"Store: IMAP sessions":                                 {storeConf, processes("imap")},
	"Store: POP3 sessions":                                 {storeConf, processes("pop3")},
	"Store: deliveries":                                    {storeConf, processes("lmtp")},
	"Store: IMAP sessions of one user":                     {storeConf, `(?m)^mail_max_userip_connections = (\d+)$`},
	"Store: POP3 sessions of one user":                     {storeConf, `(?m)^protocol pop3 \{\n  mail_max_userip_connections = (\d+)$`},
	"Port 25: connections":                                 {postfixServices, `(?m)^smtp +inet .* (\d+) +smtpd$`},
	"Port 25: connections of one client":                   {compose, constant("smtpd_client_connection_count_limit")},
	"Port 25: slowest sender":                              {postfixServices, `(?m)^  -o smtpd_min_data_rate=(\d+)$`},
	"Postfix: deliveries to other servers":                 {postfixServices, `(?m)^smtp +unix .* (\d+) +smtp$`},
	"Postfix: deliveries to one domain outside":            {compose, `(?m)^      smtp_destination_concurrency_limit = (\d+)$`},
	"Postfix: deliveries to edge Dovecot":                  {postfixServices, `(?m)^lmtp +unix .* (\d+) +lmtp$`},
	"Port 465: connections":                                {postfixServices, `(?m)^submissions +inet .* (\d+) +smtpd$`},
	"Port 587: connections":                                {postfixServices, `(?m)^submission +inet .* (\d+) +smtpd$`},
	"Port 465: logins of one client in a minute":           {postfixServices, `(?m)^submissions .*(?:\n  -o .*)*\n  -o smtpd_client_auth_rate_limit=(\d+)$`},
	"Port 587: logins of one client in a minute":           {postfixServices, `(?m)^submission .*(?:\n  -o .*)*\n  -o smtpd_client_auth_rate_limit=(\d+)$`},
	"`nuntius-edge`: SMTP login connections":               {"internal/edge/sasl.go", constant("maxSASLConnections")},
	"`nuntius-edge`: policy connections":                   {"internal/edge/policy.go", constant("maxPolicyConnections")},
	"Recipients of one mailbox in an hour":                 {sendingDefaults, sendingDefault("mailbox_hour")},
	"Recipients of one mailbox in a day":                   {sendingDefaults, sendingDefault("mailbox_day")},
	"Recipients of one edge in an hour":                    {sendingDefaults, sendingDefault("edge_hour")},
	"Port 25: new connections of one client in a minute":   {postfixServices, connectionRate("smtp")},
	"Port 465: new connections of one client in a minute":  {postfixServices, connectionRate("submissions")},
	"Port 587: new connections of one client in a minute":  {postfixServices, connectionRate("submission")},
	"`nuntius-edge`: SMTP password checks":                 {"internal/edge/sasl.go", constant("maxSASLVerify")},
	"Logins of one user in 30 s: IMAP":                     {"internal/edge/places.go", constant("imapPlaces")},
	"Logins of one user in 30 s: POP3":                     {"internal/edge/places.go", constant("pop3Places")},
	"Control gate: join connections":                       {"internal/gate/limit.go", `(?m)^const joinConns = (\d+)$`},
	"Control gate: connections of one server":              {"internal/gate/limit.go", `(?m)^const serverConns = (\d+)$`},
	"Control gate: seconds of a connection":                {"internal/gate/limit.go", `(?m)^const controlLifetime = (\d+) \* time\.Second$`},
	"Certificates that a server gets in 10 days":           {"internal/pki/issuer.go", `(?m)^const MaxNewCertificates = (\d+)$`},
	"Edge and store gate: connections kept for mail":       {"internal/gate/limit.go", `(?m)^const deliveryReserve = (\d+)$`},
	"Free disk that new mail needs":                        {compose, constant("queue_minfree")},
	"Days that mail waits in the queue":                    {compose, `(?m)^\s*maximal_queue_lifetime = (\d+)d$`},
	"Edge Dovecot and Postfix: receive buffer":             {compose, clientBuffer("tcp_rmem")},
	"Edge Dovecot and Postfix: send buffer":                {compose, clientBuffer("tcp_wmem")},
	"Mail size":                                            {compose, constant("message_size_limit")},
	"Filter: largest file that ClamAV reads":               {compose, `(?m)^\s*MaxFileSize (\d+)M$`},
	"Filter: all that ClamAV reads of one mail":            {compose, `(?m)^\s*MaxScanSize (\d+)M$`},
	"Filter: milliseconds of ClamAV for one mail":          {compose, `(?m)^\s*MaxScanTime (\d+)$`},
	"Filter: largest Office file for olefy":                {filterConf, constant("max_office_file")},
	"Filter: seconds of olevba for one file":               {"images/olefy/nuntius-olevba", constant("SECONDS")},
	"Filter: parts and Office files asked about singly":    {filterConf, constant("max_parts")},
	"Filter: parts of a clean mail asked about singly":     {filterConf, constant("max_clean_parts")},
	"Filter: seconds until the last question of a mail":    {filterConf, seconds("last_question")},
	"Filter: seconds of a question to ClamAV":              {filterConf, seconds("clamd_timeout")},
	"Filter: seconds of a question to olefy":               {filterConf, seconds("olefy_timeout")},
	"Filter: seconds of a mail in rspamd":                  {filterConf, seconds("task_timeout")},
	"Filter: seconds of a start or a reload of ClamAV":     {"deploy/filter/clamav/nuntius-clamd", `(?m)^longest=\$\{NUNTIUS_LONGEST_SECONDS:-(\d+)\}$`},

	"Filter: points for the folder Junk":                                      {"deploy/filter/rspamd/points.lua", `(?m)^  junk = (\d+),`},
	"Filter: points for a delay":                                              {"deploy/filter/rspamd/points.lua", `(?m)^  delay = (\d+),`},
	"Filter: seconds of that delay":                                           {filterConf, seconds("delay")},
	"Filter: learned mails of each kind before words count":                   {filterConf, constant("min_learns")},
	"Filter: mails of one mailbox that teach in a day":                        {filterConf, constant("mailbox_a_day")},
	"Filter: groups of words that one mail teaches":                           {filterConf, constant("groups_a_mail")},
	"Filter: entries in Valkey up to which mail of users teaches":             {filterConf, constant("most_entries")},
	"Filter: days until learned words end":                                    {filterConf, constant("keep_days")},
	"Filter: size of a mail for `nuntius-teach`":                              {"deploy/filter/rspamd/nuntius-teach", `(?m)^most=\$\(\((\d+) \* 1024 \* 1024\)\)`},
	"Filter: length of a `From` line that is read":                            {"deploy/filter/rspamd/sender.lua", `(?m)^local MOST_FROM = (\d+)$`},
	"Filter: length of all header lines that are read":                        {"deploy/filter/rspamd/sender.lua", `(?m)^local MOST_HEAD = (\d+)$`},
	"Filter: points for a refusal":                                            {"deploy/filter/rspamd/points.lua", `(?m)^  refuse = (\d+),`},
	"Filter: text of a mail in which letters of two alphabets are looked for": {"deploy/filter/rspamd/spam.lua", `(?m)^local MOST_TEXT = (\d+)$`},

	"Web pages: different wrong logins of one address before a ban":    {pages, constant("guessesOfSource")},
	"Web pages: the same after a good login":                           {pages, constant("guessesOfKnown")},
	"Web pages: wrong logins remembered of one address":                {pages, constant("maxWrongLogins")},
	"Web pages: addresses with remembered logins":                      {pages, constant("maxAddresses")},
	"Web pages: different wrong logins for one account":                {pages, constant("guessesOfAccount")},
	"Web pages: different wrong logins of administrators in all":       {pages, constant("guessesOfAdmins")},
	"Web pages: different wrong logins of users in all":                {pages, constant("guessesOfUsers")},
	"Web pages: wrong logins of one address":                           {pages, constant("triesOfSource")},
	"Web pages: wrong logins of one address for one account":           {pages, constant("triesAtAccount")},
	"Web pages: different wrong logins of one address for one account": {pages, constant("guessesAtAccount")},
	"Web pages: wrong codes with the right password in a day":          {pages, constant("wrongCodes")},
	"Web pages: password checks that wait":                             {pagesPlace, constant("maxWaiting")},
	"Web pages: password checks of one client":                         {pagesPlace, constant("maxOfSource")},
	"Web pages: seconds that a password check waits":                   {pagesPlace, `(?m)^\s*placeWait\s*= (\d+) \* time\.Second$`},

	"Forwarded: recipients of one alias in an hour":               {forwards, constant("forwardHour")},
	"Forwarded: recipients of one alias in a day":                 {forwards, constant("forwardDay")},
	"Forwarded: recipients of all aliases of one edge in an hour": {forwards, constant("forwardEdge")},
	"Notices to one first sender in an hour":                      {forwards, constant("noticeHour")},
	"Notices to all first senders of one edge in an hour":         {forwards, constant("noticeEdge")},
	"Postfix: second passes of forwarded mail":                    {postfixServices, `(?m)^127\.0\.0\.1:10025 +inet .* (\d+) +smtpd$`},
}

func read(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTableOfLimits(t *testing.T) {
	want := map[string]string{}
	for row, source := range sources {
		found := regexp.MustCompile(source.expr).FindAllStringSubmatch(read(t, source.file), -1)
		if len(found) != 1 {
			t.Errorf("%s: %d matches in %s, want one", row, len(found), source.file)
			continue
		}
		want[row] = strings.ReplaceAll(found[0][1], "_", "")
	}
	// A ban by a page is one for the edges, so they count alike.
	for edge, page := range map[string]string{
		"Different wrong logins of one address before a ban": "Web pages: different wrong logins of one address before a ban",
		"The same after a good login":                        "Web pages: the same after a good login",
		"Wrong logins remembered of one address":             "Web pages: wrong logins remembered of one address",
		"Addresses with remembered logins":                   "Web pages: addresses with remembered logins",
	} {
		if want[edge] != want[page] {
			t.Errorf("%s: %s at an edge, %s at a page", edge, want[edge], want[page])
		}
	}
	want["Memory of one Argon2id check"] += " MiB"
	want["Gates: receive buffer, each side"] += " KiB"
	want["Gates: send buffer, each side"] += " KiB"
	want["Filter: largest file that ClamAV reads"] += " MiB"
	want["Filter: all that ClamAV reads of one mail"] += " MiB"
	want["Filter: size of a mail for `nuntius-teach`"] += " MiB"
	want["Control: size of a copy of a refused mail"] += " MiB"
	want["Control: all copies of refused mail"] += " GiB"
	want["Control: deleted copies that are not free again yet"] += " MiB"
	want["Filter gate: size of a medium mail"] += " MiB"
	want["Filter gate: size of a large mail"] += " MiB"

	var template struct {
		Services map[string]struct {
			Memory string `yaml:"mem_limit"`
			PIDs   int    `yaml:"pids_limit"`
		} `yaml:"services"`
	}
	text := read(t, compose)
	if err := yaml.Unmarshal([]byte(text), &template); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "--max-conns") {
		t.Error("docker-compose.yml sets --max-conns: the table has the gates' defaults")
	}
	total := 0
	for name, service := range template.Services {
		number, unit := strings.TrimRight(service.Memory, "mg"), strings.TrimLeft(service.Memory, "0123456789")
		mib, err := strconv.Atoi(number)
		if err != nil || unit != "m" && unit != "g" {
			t.Fatalf("%s: mem_limit %q", name, service.Memory)
		}
		if unit == "g" {
			mib *= 1024
		}
		if name != "edge-addresses" { // runs only for a moment
			total += mib
		}
		want["Memory / processes of `"+name+"`"] = fmt.Sprintf("%d MiB / %d", mib, service.PIDs)
	}

	doc := read(t, "docs/development/architecture.md")
	if sum := fmt.Sprintf("template totals **%d MiB**", total); !strings.Contains(strings.Join(strings.Fields(doc), " "), sum) {
		t.Errorf("section 9 does not have the template's total, %d MiB", total)
	}
	_, table, ok := strings.Cut(doc, "\n### Every limit\n")
	if !ok {
		t.Fatal("architecture.md has no table of limits")
	}
	table, _, _ = strings.Cut(table, "\n## ")
	got := map[string]string{}
	for _, line := range strings.Split(table, "\n") {
		cells := strings.Split(line, " | ")
		if len(cells) != 4 || cells[0] == "| Limit" {
			continue
		}
		row := strings.TrimPrefix(cells[0], "| ")
		if _, twice := got[row]; twice {
			t.Errorf("%s: two rows", row)
		}
		got[row] = cells[1]
		if want[row] != cells[1] {
			t.Errorf("%s: the table says %q, the files %q", row, cells[1], want[row])
		}
	}
	for row, value := range want {
		if _, ok := got[row]; !ok {
			t.Errorf("%s: %s in the files, no row in the table", row, value)
		}
	}
}

// The filter's limits fit together (pklnx/nuntius#160): each time limit ends before the
// one around it, so a mail that takes too long is delivered with the mark and is not put
// off for ever. And whatever Postfix takes fits through rspamd and ClamAV.
func TestFilterLimits(t *testing.T) {
	number := func(file, expr string) int {
		t.Helper()
		found := regexp.MustCompile(expr).FindStringSubmatch(read(t, file))
		if found == nil {
			t.Fatalf("no match for %s in %s", expr, file)
		}
		n, err := strconv.Atoi(found[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	last := number(filterConf, seconds("last_question"))
	clamd, olefy := number(filterConf, seconds("clamd_timeout")), number(filterConf, seconds("olefy_timeout"))
	task := number(filterConf, seconds("task_timeout"))
	for _, order := range []struct {
		what         string
		inner, outer int
	}{
		{"ClamAV's own limit and the question", number(compose, `(?m)^\s*MaxScanTime (\d+)$`) / 1000, clamd},
		{"olevba's limit and the question", number("images/olefy/nuntius-olevba", constant("SECONDS")), olefy},
		{"the last question and the mail", last + max(clamd, olefy), task},
		{"the mail and its place in the filter gate", task, number(largeMails, `(?m)^\s*placeHold\s*= (\d+) \* time\.Second$`)},
		{"the mail and the worker", task, number(filterConf, `(?s)\nworker "rspamd_proxy" \{\n.*?\n  timeout = (\d+)s;\n`)},
		{"Postfix's largest mail and rspamd", number(compose, constant("message_size_limit")), number(filterConf, constant("max_message"))},
		{"Postfix's largest mail and ClamAV", number(compose, constant("message_size_limit")), number(compose, `(?m)^\s*StreamMaxLength (\d+)M$`) << 20},
	} {
		if order.inner >= order.outer {
			t.Errorf("%s: %d is not below %d", order.what, order.inner, order.outer)
		}
	}
	// Every place of Postfix for mail has a connection to the filter.
	places := 0
	for _, port := range []string{"smtp", "submission", "submissions"} {
		places += number(postfixServices, `(?m)^`+port+` +inet .* (\d+) +smtpd$`)
	}
	if got := number(gateLimits, `(?m)^const filterConns = (\d+)$`); got < places {
		t.Errorf("the filter gets %d connections, Postfix has %d places for mail", got, places)
	}
	// One edge gate with all its connections still has some to spare at the filter gate,
	// and does not take all of its places.
	edge, server := number(gateLimits, `(?m)^const filterConns = (\d+)$`), number(gateLimits, `(?m)^const filterServerConns = (\d+)$`)
	if all := number(gate, `DefaultMaxConns = .*RoleFilter: (\d+)`); server <= edge || server >= all {
		t.Errorf("the filter gate gives one edge %d connections, want more than %d and fewer than %d", server, edge, all)
	}
	// The test's mails go up to the limit and one above.
	if got, want := number("scripts/testdata/filter/mails.py", constant("CLEAN_PARTS")), number(filterConf, constant("max_clean_parts")); got != want {
		t.Errorf("mails.py tests %d parts, the limit is %d", got, want)
	}
	// The rule looks at the sizes in an archive with ClamAV's limits.
	for name, setting := range map[string]string{"max_file": "MaxFileSize", "max_archive": "MaxScanSize"} {
		if got, want := number(filterConf, constant(name)), number(compose, `(?m)^\s*`+setting+` (\d+)M$`)<<20; got != want {
			t.Errorf("%s is %d, ClamAV's %s is %d", name, got, setting, want)
		}
	}
}

// A try to deliver a released mail belongs to its edge for longer than everything that the
// edge does for it together. Otherwise another edge would deliver it as well.
func TestReleasedMailTimes(t *testing.T) {
	number := func(file, name string) int {
		t.Helper()
		found := regexp.MustCompile(constant(name)).FindStringSubmatch(read(t, file))
		if found == nil {
			t.Fatalf("no %s in %s", name, file)
		}
		n, err := strconv.Atoi(found[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	most := number(releaseLMTP, "lmtpOpen") + number(releaseLMTP, "lmtpMail")
	if got := number(releases, "ReleaseLease") * 60; got < most+60 {
		t.Errorf("a try lasts %d s, an edge can need %d", got, most)
	}
	// It ends no mail whose parts are all within their own time.
	if got, want := number(releaseLMTP, "lmtpMail"), number(releasePass, "refusedFetch")+2*number(releaseLMTP, "lmtpWrite")+number(releaseLMTP, "lmtpLast"); got < want {
		t.Errorf("a mail and its answers have %d s, their parts can need %d", got, want)
	}
	// What control keeps, the edge takes.
	if got, want := number("internal/agentprotocol/refused.go", "MaxRefusedMail"), regexp.MustCompile(`Copy: (\d+) << 20,`).FindStringSubmatch(read(t, copies))[1]; strconv.Itoa(got) != want {
		t.Errorf("an edge takes %d MiB, control keeps %s", got, want)
	}
}

// A connection with refused mail lasts longer than the handshake, a wait behind an
// upload and its own upload, each upload with 4 s for its headers.
func TestRefusedMailTimes(t *testing.T) {
	number := func(file, expr string) int {
		t.Helper()
		found := regexp.MustCompile(expr).FindStringSubmatch(read(t, file))
		if found == nil {
			t.Fatalf("no match for %s in %s", expr, file)
		}
		n, err := strconv.Atoi(found[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	upload := number(intake, `(?m)^\s*uploadTime = (\d+) \* time\.Second$`) + 4
	handshake := number("internal/gate/gate.go", `(?m)^\s*handshakeTimeout = (\d+) \* time\.Second$`)
	conns, places := number(gateLimits, sources["Control gate: connections with refused mail"].expr), number(intake, constant("Uploads"))
	most := handshake + (conns+places-1)/places*upload
	if got := number(gateLimits, sources["Control gate: seconds of one with refused mail"].expr); got <= most {
		t.Errorf("the gate ends a connection after %d s, an upload can need %d", got, most)
	}
	// The filter waits as long as control may need, sends what control keeps, and has a
	// place for the largest one while another is on its way.
	if got := number(filterConf, seconds("copy_timeout")); got <= upload {
		t.Errorf("the filter waits %d s for control, an upload can need %d", got, upload)
	}
	largest := number(copies, `Copy: (\d+) << 20,`) << 20
	if got := number(filterConf, constant("max_copy")); got != largest {
		t.Errorf("the filter sends copies up to %d bytes, control keeps up to %d", got, largest)
	}
	if got := number(filterConf, constant("max_copies_size")); got < 2*largest {
		t.Errorf("the filter keeps %d bytes of copies, want two of %d", got, largest)
	}
}

// The operator's pages name the numbers of the edge's firewall file.
func TestFirewallNumbersInGuides(t *testing.T) {
	limit := func(ports string) string {
		t.Helper()
		found := regexp.MustCompile(oneClient(ports)).FindStringSubmatch(read(t, firewall))
		if found == nil {
			t.Fatalf("no limit for %s", ports)
		}
		return found[1]
	}
	imap, pop3, smtp := limit("993"), limit("995"), limit("{ 25, 465, 587 }")
	for page, texts := range map[string][]string{
		"mail.md": {
			imap + " on port 993, " + pop3 + " on 995 and " + smtp + " on each of 25, 465 and 587",
			"| " + imap + " on 993, " + pop3 + " on 995 |",
			smtp + " packets a minute keep it out of port 25, 465 or 587, and " + imap + " out of 993",
		},
		"larger-server.md": {"(now " + imap + " on 993 and " + pop3 + " on 995)"},
	} {
		words := strings.Join(strings.Fields(read(t, "docs/operations/"+page)), " ")
		for _, text := range texts {
			if !strings.Contains(words, text) {
				t.Errorf("%s does not say %q", page, text)
			}
		}
	}
}

// The edge gate and the store gate have room for every connection they allow,
// with the socket buffers of both sides full in both directions, and for Go:
// otherwise slow readers end the gate and all its connections
// (pklnx/nuntius#143). Linux doubles the size a program sets for a buffer, and
// a quarter more is for what it keeps besides: full connections held 268 KiB
// on average. larger-server.md tells an operator the same number.
func TestGateMemory(t *testing.T) {
	number := func(text, expr string) int {
		t.Helper()
		found := regexp.MustCompile(expr).FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("no match for %s", expr)
		}
		n, err := strconv.Atoi(found[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	buffers := read(t, gateBuffers)
	const sides, doubled = 2, 2
	perConnection := sides * doubled * (number(buffers, `recvBuffer = (\d+) << 10`) + number(buffers, `sendBuffer = (\d+) << 10`)) * 5 / 4 // KiB
	for _, expr := range []string{`(\d+) KiB for each further connection`, `(\d+) KiB\s+more for each further connection`} {
		if n := number(read(t, "docs/operations/larger-server.md"), expr); n != perConnection {
			t.Errorf("larger-server.md has %d KiB for each further connection, want %d", n, perConnection)
		}
	}
	// The edge gate's connections for the filter come on top of its own.
	forFilter := map[string]int{"edge-gate": number(read(t, gateLimits), `(?m)^const filterConns = (\d+)$`)}
	for service, role := range map[string]string{"edge-gate": "RoleEdge", "store-gate": "RoleStore", "filter-gate": "RoleFilter"} {
		_, block, ok := strings.Cut(read(t, compose), "\n  "+service+":\n")
		if !ok {
			t.Fatalf("docker-compose.yml has no %s", service)
		}
		limit := number(block, `(?m)^    mem_limit: (\d+)m$`)
		goLimit := number(block, `(?m)^      GOMEMLIMIT: (\d+)MiB$`)
		sockets := (number(read(t, gate), `DefaultMaxConns = .*`+role+`: (\d+)`) + forFilter[service]) * perConnection / 1024
		if sockets+goLimit > limit {
			t.Errorf("%s: %d MiB for the connections and %d MiB for Go do not fit into %d MiB", service, sockets, goLimit, limit)
		}
	}
	// The front (pklnx/nuntius#220) has the same buffers, and only the client's side of a
	// connection whose first message is still coming.
	pass, places := read(t, frontPass), read(t, frontPlaces)
	perWeb := sides * doubled * (number(pass, `recvBuffer += (\d+) << 10`) + number(pass, `sendBuffer += (\d+) << 10`)) * 5 / 4 // KiB
	sockets := (number(places, constant("maxWeb"))*perWeb + number(places, constant("maxOpening"))*perWeb/2) / 1024
	_, block, _ := strings.Cut(read(t, compose), "\n  edge-front:\n")
	limit, goLimit := number(block, `(?m)^    mem_limit: (\d+)m$`), number(block, `(?m)^      GOMEMLIMIT: (\d+)MiB$`)
	if sockets+goLimit > limit {
		t.Errorf("edge-front: %d MiB for the connections and %d MiB for Go do not fit into %d MiB", sockets, goLimit, limit)
	}
}

// One user with slow connections does not fill edge Dovecot, and slow senders do not
// fill Postfix (pklnx/nuntius#146): the socket buffers of as many connections fit into
// mem_limit next to the service's own memory with all connections in use (measured,
// architecture section 9).
func TestClientBuffersFit(t *testing.T) {
	value := func(row string) int {
		t.Helper()
		found := regexp.MustCompile(sources[row].expr).FindStringSubmatch(read(t, sources[row].file))
		if found == nil {
			t.Fatalf("no match for %s", row)
		}
		n, err := strconv.Atoi(found[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	var template struct {
		Services map[string]struct {
			Memory  string            `yaml:"mem_limit"`
			Sysctls map[string]string `yaml:"sysctls"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(read(t, compose)), &template); err != nil {
		t.Fatal(err)
	}
	// Logins at the same moment pass the store's limit, by one less than the places.
	user := value("Store: IMAP sessions of one user") + value("Logins of one user in 30 s: IMAP") - 1 +
		value("Store: POP3 sessions of one user") + value("Logins of one user in 30 s: POP3") - 1
	smtp := value("Port 25: connections") + value("Port 465: connections") + value("Port 587: connections")
	const mib, ownDovecot = 1 << 20, 175
	// The CI check with real connections counts with the same two numbers.
	if want := fmt.Sprintf(" most=%d own=%d\n", user, ownDovecot); !strings.Contains(read(t, "scripts/two-stores-slow.sh"), want) {
		t.Errorf("scripts/two-stores-slow.sh does not count with%s", want)
	}
	for service, need := range map[string]func(receive, send int) int{
		// Towards the client and towards the store.
		"edge-dovecot": func(receive, send int) int { return ownDovecot*mib + user*2*(receive+send) },
		// Its answers are short.
		"edge-postfix": func(receive, _ int) int { return 208*mib + smtp*receive },
	} {
		got := template.Services[service]
		// The service's own maxima, which must be those of the table.
		maximum := func(key, row string) int {
			t.Helper()
			fields := strings.Fields(got.Sysctls["net.ipv4."+key])
			if len(fields) != 3 {
				t.Fatalf("%s has no bound for its socket buffers: %s is %q", service, key, fields)
			}
			n, err := strconv.Atoi(fields[2])
			if err != nil {
				t.Fatal(err)
			}
			if want := value(row); n != want {
				t.Errorf("%s: the maximum of %s is %d, in the table of limits %d", service, key, n, want)
			}
			return n
		}
		need := need(maximum("tcp_rmem", "Edge Dovecot and Postfix: receive buffer"), maximum("tcp_wmem", "Edge Dovecot and Postfix: send buffer"))
		limit, err := strconv.Atoi(strings.TrimSuffix(got.Memory, "m"))
		if err != nil {
			t.Fatal(err)
		}
		if need > limit*mib {
			t.Errorf("%s needs %d MiB with slow connections, its mem_limit is %d MiB", service, need/mib, limit)
		}
	}
}
