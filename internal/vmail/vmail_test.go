package vmail

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../.."

func read(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The files that decide who owns and who reads the mail and the keys: every
// number in the parentheses is the uid or gid of vmail.
var places = []struct {
	file, pattern string
	matches       int
}{
	{"images/dovecot/Dockerfile", `groupadd --system --gid (\d+) vmail `, 1},
	{"images/dovecot/Dockerfile", `useradd --system --uid (\d+) --gid vmail `, 1},
	{"images/dovecot/Dockerfile", `install -d -o (\d+) -g (\d+) `, 3},
	{"images/dovecot/Dockerfile", `(?m)^USER (\d+):(\d+)$`, 1},
	{"images/dovecot/check-install", `getent passwd vmail \| cut -d: -f3,4\)" = (\d+):(\d+) \]`, 1},
	{"images/dovecot/check-install", `/run/dovecot\)" = '(\d+):(\d+) 755' \]`, 1},
	{"images/dovecot/nuntius-dovecot-start", `(?m)^vmail=(\d+)$`, 1},
	{"Dockerfile", `--chown=65532:(\d+) --chmod=0750 /out/dovecot /var/lib/nuntius`, 1},
	{"docker-compose.yml", `group_add: \["(\d+)", "2528", "11333"\]`, 1},
	{"docker-compose.yml", `o: nosuid,nodev,noexec,size=1m,uid=([1-9]\d*),gid=(\d+),mode=0750`, 1},
	{".github/workflows/ci.yml", `--groups "\$\(id -G \| tr ' ' ','\),(\d+)"`, 1},
}

func TestEveryPlaceHasTheNumber(t *testing.T) {
	for _, p := range places {
		found := regexp.MustCompile(p.pattern).FindAllStringSubmatch(read(t, p.file), -1)
		if len(found) != p.matches {
			t.Errorf("%s: %d matches of %s, want %d", p.file, len(found), p.pattern, p.matches)
		}
		for _, m := range found {
			for _, id := range m[1:] {
				if id != strconv.Itoa(ID) {
					t.Errorf("%s: %q has %s, want %d", p.file, m[0], id, ID)
				}
			}
		}
	}
	if user := compose(t)["store-dovecot"].User; user != strconv.Itoa(ID)+":"+strconv.Itoa(ID) {
		t.Errorf("store-dovecot runs as %q, want %d", user, ID)
	}
}

// oldID finds the former number where it stands for an account. In other
// places 1000 is a limit, a time or a number of rounds. Text for people may name
// it ("uid 1000"); there only oldIDCommand counts.
var (
	oldIDCommand = regexp.MustCompile(`\b1000:(1000|2525)\b|65532:1000\b|--(group-add|re[ug]id|groups)[ =](0,)?1000\b`)
	oldID        = regexp.MustCompile(oldIDCommand.String() + `|[ug]id ?[= ]? ?1000\b|\bgroups?[ =](0,)?1000\b`)
)

// oldIDAllowed are the files where the former number is right, with the number
// of such lines; 0 is any number.
var oldIDAllowed = map[string]struct {
	lines int
	why   string
}{
	"internal/dovecotset/migrate.go":              {1, "the exact text of an old file"},
	"internal/agent/dovecot_native_test.go":       {1, "the exact text of an old file"},
	"internal/agent/oldvolume_test.go":            {0, "tests a volume that belongs to it"},
	"internal/vmail/vmail_test.go":                {0, "this test"},
	"docker-compose.yml":                          {3, "filter-clamd and filter-freshclam, see lowUsers, and the status volume of the first"},
	"images/dovecot/nuntius-dovecot-start":        {1, "names a volume that belongs to it"},
	"scripts/image-test.sh":                       {0, "tests a volume that belongs to it"},
	"scripts/signatures-test.sh":                  {0, "the ClamAV image's user"},
	"scripts/testdata/protection/coverage_lab.py": {0, "the ClamAV image's user"},
	"scripts/testdata/protection/scanner_lab.py":  {0, "the ClamAV image's user"},
}

func TestNoPlaceKeepsTheOldNumber(t *testing.T) {
	used := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			// prototypes holds finished measurements with another image.
			if name == ".git" || name == "prototypes" {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		pattern := oldID
		if strings.HasSuffix(name, ".md") || name == "scripts/release-notes.sh" {
			pattern = oldIDCommand
		}
		allowed, ok := oldIDAllowed[name]
		for i, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, "1000") || !pattern.MatchString(line) {
				continue
			}
			used[name]++
			if !ok || allowed.lines > 0 && used[name] > allowed.lines {
				t.Errorf("%s:%d has the former uid or gid of vmail: %s", name, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, allowed := range oldIDAllowed {
		if used[name] < max(allowed.lines, 1) {
			t.Errorf("%s has the former number in %d lines, allowed are %d (%s)", name, used[name], allowed.lines, allowed.why)
		}
	}
}

type service struct {
	User string `yaml:"user"`
}

func compose(t *testing.T) map[string]service {
	t.Helper()
	var c struct {
		Services map[string]service `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "docker-compose.yml")), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Services) < 15 {
		t.Fatalf("%d services", len(c.Services))
	}
	return c.Services
}

// lowUsers are the only accounts below 10000, each with the reason. An
// ordinary account of the host may have such a number, and could then read the
// container's files through /proc/<pid>/root.
var lowUsers = map[string]string{
	"service postgres 999":          "the official image's user; docs/operations/agent.md tells the operator",
	"service filter-valkey 999":     "the official image's user; docs/operations/agent.md tells the operator",
	"service filter-clamd 1000":     "the official image's user, which alone may read the signatures; it reads every mail, and docs/operations/agent.md tells the operator",
	"service filter-freshclam 1000": "the official image's user; it writes the signatures that filter-clamd reads, and docs/operations/agent.md tells the operator",
	"service edge-dovecot 0":        "root of the host can read everything anyway; the processes drop to vmail and dovenull",
	"service edge-postfix 0":        "root of the host can read everything anyway; the processes drop to postfix (10025)",
	"image dovecot user 2527":       "dovenull, the edge's login processes: the privilege split keeps the key files from it; useradd reaches the number only after 1,500 accounts",
	"image dovecot group 2525":      "a group of one socket, no process has it as its user",
	"image dovecot group 2526":      "a group of one socket, no process has it as its user",
	"image dovecot group 2527":      "dovenull",
	"image dovecot group 2528":      "a group of one socket, no process has it as its user",
	"image postfix group 2525":      "a group of one socket, no process has it as its user",
}

func TestNoContainerRunsAsALikelyHostAccount(t *testing.T) {
	var low, users []string
	add := func(what, id string) {
		n, err := strconv.Atoi(id)
		if err != nil {
			t.Errorf("%s: %q is no number", what, id)
		} else if n < 10000 {
			low = append(low, what+" "+id)
		}
		// Every Debian has 65534 (nobody), so the command would always print it.
		if !strings.HasSuffix(what, " group") && id != "0" && id != "65534" {
			users = append(users, id)
		}
	}
	for name, s := range compose(t) {
		uid, _, _ := strings.Cut(s.User, ":")
		if uid == "" {
			uid = "0" // Without user: the image's, checked below for our images.
		}
		add("service "+name, uid)
	}
	files, err := filepath.Glob(filepath.Join(root, "images", "*", "Dockerfile"))
	if err != nil || len(files) < 5 {
		t.Fatalf("%d Dockerfiles, %v", len(files), err)
	}
	account := regexp.MustCompile(`\b(?:(user|group)add|add(user|group)) --system --[ug]id (\S+)`)
	anyAccount := regexp.MustCompile(`\b(?:(?:user|group)add|add(?:user|group)) `)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := account.FindAllStringSubmatch(string(raw), -1)
		if len(found) != len(anyAccount.FindAllString(string(raw), -1)) {
			t.Errorf("%s: an account without --system and its number", f)
		}
		for _, m := range found {
			add("image "+filepath.Base(filepath.Dir(f))+" "+m[1]+m[2], m[3])
		}
	}
	for _, l := range low {
		if lowUsers[l] == "" {
			t.Errorf("%s is below 10000: an ordinary account of the host may have this number", l)
		}
	}
	for l := range lowUsers {
		if !slices.Contains(low, l) {
			t.Errorf("%s is excepted but does not exist", l)
		}
	}

	// The command for the operator names each of them.
	const doc = "docs/operations/agent.md"
	line := regexp.MustCompile(`(?m)^getent passwd ([\d ]+)$`).FindAllStringSubmatch(read(t, doc), -1)
	if len(line) != 1 {
		t.Fatalf("%s: %d lines with getent passwd, want 1", doc, len(line))
	}
	named := strings.Fields(line[0][1])
	slices.Sort(named)
	slices.Sort(users)
	if users = slices.Compact(users); !slices.Equal(named, users) {
		t.Errorf("%s: getent passwd asks for %v, the containers run as %v", doc, named, users)
	}
}
