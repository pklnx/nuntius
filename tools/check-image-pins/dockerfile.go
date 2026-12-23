package main

import (
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/parser"

	"github.com/pklnx/nuntius/tools/internal/dockerfile"
)

// platformVars are the only variables a FROM --platform flag may carry.
var platformVars = map[string]bool{
	"$BUILDPLATFORM": true, "${BUILDPLATFORM}": true,
	"$TARGETPLATFORM": true, "${TARGETPLATFORM}": true,
}

// CheckDockerfile applies rules 1-3 of the image pin check to a Dockerfile:
//  1. a `# syntax=` directive pinned as name:X.Y.Z@sha256:<64 hex>;
//  2. every FROM, COPY --from= and RUN --mount=...,from= names an earlier
//     stage or name:tag@sha256:<64 hex>; only FROM --platform may carry a
//     variable ($BUILDPLATFORM, $TARGETPLATFORM); a FROM that continues on
//     the next line, and COPY or RUN flags that do, are reported;
//  3. every ADD from http(s):// carries --checksum=sha256:<64 hex>; ADD of
//     a git URL is reported.
//
// Policy rejects variable ADD sources, invalid mount CSV, non-backslash
// escapes, heredocs and ONBUILD, even when BuildKit can parse their syntax.
func CheckDockerfile(src []byte) []Finding {
	var out []Finding
	add := func(line int, format string, a ...any) { out = append(out, Finding{line, fmt.Sprintf(format, a...)}) }
	syntax, line, found := dockerfile.Syntax(src)
	if !found {
		add(1, "no # syntax= directive; pin the frontend as # syntax=docker/dockerfile:X.Y.Z@sha256:<64 hex>")
	} else if !pinnedSyntax.MatchString(syntax) {
		add(line, "# syntax=%s is not pinned as name:X.Y.Z@sha256:<64 hex>", syntax)
	}
	file, err := dockerfile.Parse(src)
	if err != nil {
		add(1, "Dockerfile does not parse: %v", err)
		return out
	}
	if file.EscapeToken != '\\' {
		add(file.EscapeLine(), "escape directive %q is not allowed; only the backslash is", string(file.EscapeToken))
	}

	stages := map[string]bool{} // stage names, lowercased
	nStages := 0
	for _, in := range file.AST.Children {
		if in.Value == "" {
			continue
		}
		if dockerfile.HasHeredoc(in) {
			add(in.StartLine, "here-document is not allowed; use a COPY'd script instead")
		}
		kw := strings.ToUpper(in.Value)
		args := dockerfile.Args(in)
		switch kw {
		case "ONBUILD":
			add(in.StartLine, "ONBUILD is not allowed by this check")
		case "FROM":
			if in.StartLine != in.EndLine {
				add(in.StartLine, "FROM continues on the next line; write it on one line")
			}
			checkFrom(in.StartLine, in.Flags, args, stages, add)
			nStages++
			if len(args) >= 2 && strings.EqualFold(args[len(args)-2], "AS") {
				stages[strings.ToLower(args[len(args)-1])] = true
			}
		case "COPY", "RUN", "ADD":
			continued, err := file.FlagsContinue(in)
			if err != nil {
				add(in.StartLine, "%v", err)
			} else if continued {
				add(in.StartLine, "%s has a --flag on a continuation line; put every --flag on the instruction's first line", kw)
			}
			switch kw {
			case "COPY":
				for _, v := range flagValues(in.Flags, "--from") {
					checkStageRef(in.StartLine, "COPY --from", v, stages, nStages, add)
				}
			case "RUN":
				for _, v := range flagValues(in.Flags, "--mount") {
					fields, err := mountFields(v)
					if err != nil {
						add(in.StartLine, "RUN --mount=%s does not parse as CSV: %v", v, err)
						continue
					}
					for _, kv := range fields {
						k, val, _ := strings.Cut(kv, "=")
						if strings.EqualFold(strings.TrimSpace(k), "from") {
							checkStageRef(in.StartLine, "RUN --mount from", val, stages, nStages, add)
						}
					}
				}
			case "ADD":
				checkAdd(file, in, add)
			}
		}
	}

	return out
}

// mountFields splits a --mount value into its key=value fields the way
// BuildKit does: as one CSV record, so a quoted field such as
// "from=busybox" loses its quotes. A value quoted as a whole
// (--mount="type=bind,from=x") is one field that holds commas; it is split
// once more.
func mountFields(v string) ([]string, error) {
	read := func(s string) ([]string, error) {
		return csv.NewReader(strings.NewReader(s)).Read()
	}
	fields, err := read(v)
	if err != nil {
		return nil, err
	}
	if len(fields) == 1 && strings.Contains(fields[0], ",") {
		return read(fields[0])
	}
	return fields, nil
}

// flagValues returns the value of every --name=value flag. A bare --name
// gives "", which the caller reports.
func flagValues(flags []string, name string) []string {
	var vals []string
	for _, f := range flags {
		k, v, ok := strings.Cut(f, "=")
		if !strings.EqualFold(k, name) {
			continue
		}
		if !ok {
			v = ""
		}
		vals = append(vals, v)
	}
	return vals
}

func checkFrom(line int, flags, rest []string, stages map[string]bool, add func(int, string, ...any)) {
	for _, f := range flags {
		k, v, _ := strings.Cut(f, "=")
		if !strings.EqualFold(k, "--platform") {
			add(line, "FROM flag %s is not read by this check", k)
			continue
		}
		if strings.Contains(v, "$") && !platformVars[v] {
			add(line, "FROM --platform=%s: only $BUILDPLATFORM or $TARGETPLATFORM may be a variable", v)
		}
	}
	switch {
	case len(rest) == 0:
		add(line, "FROM without an image")
		return
	case len(rest) == 2 || len(rest) > 3 || (len(rest) == 3 && !strings.EqualFold(rest[1], "AS")):
		add(line, "FROM is not of the form FROM [--platform=...] image [AS name]")
		return
	}
	image := rest[0]
	if stages[strings.ToLower(image)] || image == "scratch" {
		return
	}
	if !isPinnedImage(image) {
		add(line, "%s", unpinnedMsg("FROM image", image))
	}
}

// checkStageRef checks a --from value: an earlier stage by name or index,
// or a pinned image.
func checkStageRef(line int, what, ref string, stages map[string]bool, nStages int, add func(int, string, ...any)) {
	if ref == "" {
		add(line, "%s has no value", what)
		return
	}
	if stages[strings.ToLower(ref)] {
		return
	}
	if n, err := strconv.Atoi(ref); err == nil {
		if n >= 0 && n < nStages {
			return
		}
		add(line, "%s=%s names no earlier stage", what, ref)
		return
	}
	if !isPinnedImage(ref) {
		add(line, "%s", unpinnedMsg(what, ref))
	}
}

// isGitSource reports whether an ADD source is a git repository, which
// BuildKit clones: git@ and git:// URLs, a URL path ending in .git, and a
// URL with a #ref fragment.
func isGitSource(s string) bool {
	l := strings.ToLower(s)
	if strings.HasPrefix(l, "git@") || strings.HasPrefix(l, "git://") || strings.HasPrefix(l, "ssh://") {
		return true
	}
	if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
		return false
	}
	path, _, hasFrag := strings.Cut(l, "#")
	return hasFrag || strings.HasSuffix(strings.SplitN(path, "?", 2)[0], ".git")
}

func checkAdd(file *dockerfile.File, in *parser.Node, add func(int, string, ...any)) {
	var checksum []string
	for _, f := range in.Flags {
		k, v, _ := strings.Cut(f, "=")
		switch strings.ToLower(k) {
		case "--checksum":
			checksum = append(checksum, v)
		case "--keep-git-dir":
			add(in.StartLine, "ADD --keep-git-dir: ADD of a git repository is not allowed")
		}
	}
	srcs, err := file.Sources(in)
	if err != nil {
		add(in.StartLine, "%v", err)
		return
	}
	if len(srcs) < 2 {
		add(in.StartLine, "ADD needs a source and a destination")
		return
	}
	srcs = srcs[:len(srcs)-1]
	urls := 0
	for _, s := range srcs {
		l := strings.ToLower(s)
		if strings.Contains(s, "$") {
			// BuildKit expands ARG and ENV values in ADD sources, so a
			// variable can hold a URL that this check never sees.
			add(in.StartLine, "ADD source %q uses a variable; write the source literally", s)
			continue
		}
		if isGitSource(s) {
			add(in.StartLine, "ADD of a git URL (%s) is not allowed; ADD a release archive with --checksum", s)
			continue
		}
		if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			urls++
		}
	}
	if urls == 0 {
		return
	}
	if urls > 1 {
		add(in.StartLine, "ADD with %d URLs; ADD one URL per instruction, each with its own --checksum", urls)
		return
	}
	if len(checksum) != 1 || !sha256Checksum.MatchString(checksum[0]) {
		add(in.StartLine, "ADD from a URL needs --checksum=sha256:<64 hex>")
	}
}
