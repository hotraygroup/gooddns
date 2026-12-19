package domainlist

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gooddns/internal/config"
)

func TestParseAndMatchRules(t *testing.T) {
	input := "\ufeff# comment line\n\n" +
		"google.com # inline comment\n" +
		".youtube.com.\n" +
		"domain:Wikipedia.org\n" +
		"full:exact.example.com.\n" +
		"keyword:internal-corp\n" +
		"regexp:^r[0-9]+---sn-[a-z0-9]+\\.googlevideo\\.com$\n" +
		"regexp:^dev-\\D+\\.example\\.net$\n"

	rs, err := Parse(strings.NewReader(input), config.GroupForeign)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if rs.Group() != config.GroupForeign {
		t.Fatalf("Group = %q, want %q", rs.Group(), config.GroupForeign)
	}
	if rs.Len() != 7 {
		t.Fatalf("Len = %d, want 7", rs.Len())
	}

	m := Compile(rs)
	if m.Len() != 7 {
		t.Fatalf("Matcher.Len = %d, want 7", m.Len())
	}

	cases := []struct {
		qname string
		want  bool
	}{
		{"google.com.", true},
		{"www.google.com.", true},
		{"MAIL.GOOGLE.COM", true},
		{"notgoogle.com.", false},
		{"youtube.com.", true},
		{"m.youtube.com.", true},
		{"en.wikipedia.org.", true},
		{"wikipedia.org.", true},
		{"exact.example.com.", true},
		{"EXACT.EXAMPLE.COM", true},
		{"sub.exact.example.com.", false},
		{"api.internal-corp.local.", true},
		{"r1---sn-ab12.googlevideo.com.", true},
		{"dev-alpha.example.net.", true},
		{"dev-123.example.net.", false},
		{"", false},
		{".", false},
		{"baidu.com.", false},
	}
	for _, tc := range cases {
		g, ok := m.Match(tc.qname)
		if ok != tc.want {
			t.Errorf("Match(%q) matched=%v, want %v (group=%q)", tc.qname, ok, tc.want, g)
		}
		if ok && g != config.GroupForeign {
			t.Errorf("Match(%q) group=%q, want %q", tc.qname, g, config.GroupForeign)
		}
	}
}

func TestNilMatcherAndEmptyRuleSet(t *testing.T) {
	var nilRS *RuleSet
	if nilRS.Len() != 0 || nilRS.Group() != "" {
		t.Fatalf("nil RuleSet returned non-zero state: len=%d group=%q", nilRS.Len(), nilRS.Group())
	}

	var nilM *Matcher
	if nilM.Len() != 0 {
		t.Fatalf("nil Matcher Len = %d, want 0", nilM.Len())
	}
	if g, ok := nilM.Match("example.com."); ok || g != "" {
		t.Fatalf("nil Matcher Match = (%q, %v), want (\"\", false)", g, ok)
	}

	empty := Compile(nil, &RuleSet{group: config.GroupCN})
	if empty.Len() != 0 {
		t.Fatalf("empty Compile Len = %d, want 0", empty.Len())
	}
	if g, ok := empty.Match("example.com."); ok || g != "" {
		t.Fatalf("empty Matcher Match = (%q, %v), want (\"\", false)", g, ok)
	}
}

func TestMatcherPrecedenceAndOverride(t *testing.T) {
	foreignSet, err := Parse(strings.NewReader(`
google.com
shared.example.com
keyword:corp
regexp:^app-[a-z]+\.example\.org$
full:tie.example.org
`), config.GroupForeign)
	if err != nil {
		t.Fatalf("parse foreignSet: %v", err)
	}
	cnSet, err := Parse(strings.NewReader(`
dl.google.com
full:exact.google.com
full:tie.example.org
keyword:special-corp
regexp:^app-cn\.example\.org$
`), config.GroupCN)
	if err != nil {
		t.Fatalf("parse cnSet: %v", err)
	}
	// Longer suffix wins over shorter suffix regardless of order: test in reverse order too.
	broadCN, err := Parse(strings.NewReader(`
example.net
keyword:tiekw
regexp:^tietest\.net$
`), config.GroupCN)
	if err != nil {
		t.Fatalf("parse broadCN: %v", err)
	}
	specificForeign, err := Parse(strings.NewReader(`
cdn.example.net
full:host.example.net
keyword:tiekw
regexp:^tietest\.net$
`), config.GroupForeign)
	if err != nil {
		t.Fatalf("parse specificForeign: %v", err)
	}

	m := Compile(foreignSet, cnSet, broadCN, specificForeign)

	tests := []struct {
		qname     string
		wantGroup config.Group
		wantMatch bool
	}{
		// full: beats suffix, keyword, regexp; tie on exact/keyword/regexp picks later set.
		{"exact.google.com.", config.GroupCN, true},
		{"sub.exact.google.com.", config.GroupForeign, true},
		{"dl.google.com.", config.GroupCN, true},
		{"sub.dl.google.com.", config.GroupCN, true},
		{"www.google.com.", config.GroupForeign, true},
		{"tie.example.org.", config.GroupCN, true},
		// Longest suffix wins over shorter suffix.
		{"a.cdn.example.net.", config.GroupForeign, true},
		{"other.example.net.", config.GroupCN, true},
		{"host.example.net.", config.GroupForeign, true},
		// suffix beats keyword, keyword beats regexp; keyword/regexp tie picks later rule.
		{"corp.shared.example.com.", config.GroupForeign, true},
		{"my-special-corp.test.", config.GroupCN, true},
		{"my-corp.test.", config.GroupForeign, true},
		{"app-cn.example.org.", config.GroupCN, true},
		{"app-us.example.org.", config.GroupForeign, true},
		{"tiekw-box.test.", config.GroupForeign, true},
		{"tietest.net.", config.GroupForeign, true},
		// Keyword beats regexp when suffix misses.
		{"app-tiekw.example.org.", config.GroupForeign, true},
	}
	for _, tc := range tests {
		got, ok := m.Match(tc.qname)
		if ok != tc.wantMatch || got != tc.wantGroup {
			t.Errorf("Match(%q) = (%q, %v), want (%q, %v)", tc.qname, got, ok, tc.wantGroup, tc.wantMatch)
		}
	}
}

func TestParseRejectsInvalidInputs(t *testing.T) {
	if _, err := Parse(strings.NewReader("example.com\n"), config.Group("invalid")); err == nil {
		t.Fatal("expected error for invalid group")
	}

	invalidCases := []struct {
		name  string
		input string
	}{
		{"html page", "<!DOCTYPE html>\n<html><body>404</body></html>\n"},
		{"unknown prefix", "http://example.com\n"},
		{"leading dot in full", "full:.example.com\n"},
		{"double dot domain", "a..b.com\n"},
		{"leading double dot", "..example.com\n"},
		{"domain with spaces", "bad domain.com\n"},
		{"empty keyword", "keyword:   \n"},
		{"keyword with spaces", "keyword:foo bar\n"},
		{"empty regexp", "regexp:   \n"},
		{"invalid regexp", "regexp:[unclosed\n"},
		{"long regexp", "regexp:" + strings.Repeat("a", maxRegexpLen+1) + "\n"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(tc.input), config.GroupForeign); err == nil {
				t.Fatalf("Parse(%q) succeeded, want error", tc.input)
			}
		})
	}

	var manyRegex strings.Builder
	for i := 0; i <= maxRegexpsPerSet; i++ {
		fmt.Fprintf(&manyRegex, "regexp:^a%d$\n", i)
	}
	if _, err := Parse(strings.NewReader(manyRegex.String()), config.GroupCN); err == nil {
		t.Fatal("expected error when regexp count exceeds maxRegexpsPerSet")
	}
}

func TestLoadFileAndWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "gfw.txt")
	content := []byte("google.com\nyoutube.com\n")

	if err := WriteFile(path, content); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rs, sum, err := LoadFile(path, config.GroupForeign)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if rs.Len() != 2 {
		t.Fatalf("Len = %d, want 2", rs.Len())
	}
	wantSum := sha256.Sum256(content)
	if sum != wantSum {
		t.Fatalf("sha256 = %x, want %x", sum, wantSum)
	}

	// Preserve existing file mode on overwrite.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	updated := []byte("github.com\n")
	if err := WriteFile(path, updated); err != nil {
		t.Fatalf("WriteFile update: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("file mode = %o, want 0640", info.Mode().Perm())
	}

	// Symlinked staging .tmp must be refused by O_NOFOLLOW.
	other := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(other, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("overwrite.com\n")); err == nil {
		t.Fatal("WriteFile succeeded despite symlinked .tmp file")
	}
	gotVictim, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != "keep" {
		t.Fatalf("symlink target was modified: %q", string(gotVictim))
	}
}

func TestContainmentAndWildcardPrefix(t *testing.T) {
	rs, err := Parse(strings.NewReader("a.com\n*.b.com\ndomain:*.c.com\n"), config.GroupForeign)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m := Compile(rs)
	for _, wantMatch := range []string{
		"a.com.", "x.a.com.", "y.a.com.", "deep.x.a.com.",
		"b.com.", "x.b.com.", "y.b.com.",
		"c.com.", "sub.c.com.",
	} {
		if g, ok := m.Match(wantMatch); !ok || g != config.GroupForeign {
			t.Errorf("Match(%q) = (%q, %v), want (foreign, true)", wantMatch, g, ok)
		}
	}
	for _, wantMiss := range []string{"xa.com.", "ba.com.", "a.com.cn."} {
		if g, ok := m.Match(wantMiss); ok {
			t.Errorf("Match(%q) = (%q, %v), want miss", wantMiss, g, ok)
		}
	}

	// full: must NOT accept leading wildcard "*." or ".".
	if _, err := Parse(strings.NewReader("full:*.a.com\n"), config.GroupForeign); err == nil {
		t.Fatal("Parse accepted full:*.a.com")
	}
}

func TestParseDeduplicatesRules(t *testing.T) {
	input := strings.Join([]string{
		"a.com",
		"domain:a.com",
		".a.com.",
		"*.A.COM",
		"full:exact.example",
		"full:EXACT.EXAMPLE.",
		"keyword:corp",
		"keyword:CORP",
		"regexp:^dev-[0-9]+\\.example$",
		"regexp:^dev-[0-9]+\\.example$",
	}, "\n")
	rs, err := Parse(strings.NewReader(input), config.GroupCN)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if rs.Len() != 4 {
		t.Fatalf("RuleSet.Len = %d, want 4 after dedup", rs.Len())
	}
	m := Compile(rs)
	if m.Len() != 4 {
		t.Fatalf("Matcher.Len = %d, want 4 after dedup", m.Len())
	}
}

func TestMatchEscapedDotsRespectLabelBoundaries(t *testing.T) {
	rs, err := Parse(strings.NewReader("a.com\n"), config.GroupForeign)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m := Compile(rs)

	// Single label "foo\.a" under "com": escaped dot must NOT split into suffix "a.com".
	if g, ok := m.Match(`foo\.a.com.`); ok {
		t.Fatalf("Match(`foo\\.a.com.`) = (%q, %v), want miss", g, ok)
	}
	// Escaped backslash before an unescaped dot IS a real label boundary ("foo\\" + "a" + "com").
	if g, ok := m.Match(`foo\\.a.com.`); !ok || g != config.GroupForeign {
		t.Fatalf("Match(`foo\\\\.a.com.`) = (%q, %v), want (foreign, true)", g, ok)
	}
	// Trailing escaped dot must not be trimmed as root dot.
	if got := normalizeQueryName(`foo\.`); got != `foo\.` {
		t.Fatalf("normalizeQueryName(`foo\\.`) = %q, want `foo\\.`", got)
	}
}

func TestLoadAndWriteRejectDirectoriesAndSymlinkPermissions(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, _, err := LoadFile(subDir, config.GroupForeign); err == nil {
		t.Fatal("LoadFile succeeded on directory")
	}
	if err := WriteFile(subDir, []byte("a.com\n")); err == nil {
		t.Fatal("WriteFile succeeded on directory")
	}
	if _, err := os.Stat(subDir + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("WriteFile left staging file beside directory: err=%v", err)
	}

	// Replace a symlink pointing to an overly-permissive target: new file must use 0644, not target's 0777.
	target := filepath.Join(dir, "permissive.txt")
	if err := os.WriteFile(target, []byte("old.com\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "list.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(link, []byte("a.com\n")); err != nil {
		t.Fatalf("WriteFile through symlink: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("expected symlink to be replaced with a regular file")
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("replaced symlink file mode = %o, want 0644", info.Mode().Perm())
	}
}

func TestParseMixedRoutesEachRule(t *testing.T) {
	input := "\ufeff# comment line\n\n" +
		"acb.com cn # inline comment\n" +
		"bcd.com foreign\n" +
		"full:only.acb.com foreign\n" +
		"domain:*.sub.example cn\n" +
		"keyword:corp-wifi foreign\n" +
		"regexp:^ads[0-9]+\\.example\\.net$ cn\n" +
		"regexp:^foo bar#tag\\.example\\.com$ cn\n"
	sets, err := ParseMixed(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseMixed: %v", err)
	}
	m := Compile(sets...)
	if m.Len() != 7 {
		t.Fatalf("Matcher.Len = %d, want 7", m.Len())
	}
	cases := []struct {
		qname string
		group config.Group
	}{
		{"acb.com.", config.GroupCN},
		{"www.acb.com.", config.GroupCN},
		{"only.acb.com.", config.GroupForeign},
		{"sub.only.acb.com.", config.GroupCN},
		{"api.bcd.com.", config.GroupForeign},
		{"sub.example.", config.GroupCN},
		{"deep.sub.example.", config.GroupCN},
		{"my-corp-wifi.lan.", config.GroupForeign},
		{"ads12.example.net.", config.GroupCN},
		{"foo bar#tag.example.com.", config.GroupCN},
	}
	for _, tc := range cases {
		got, ok := m.Match(tc.qname)
		if !ok || got != tc.group {
			t.Errorf("Match(%q) = (%q, %v), want (%q, true)", tc.qname, got, ok, tc.group)
		}
	}
	if g, ok := m.Match("example.org."); ok {
		t.Fatalf("Match(unlisted) = (%q, %v), want miss", g, ok)
	}
	if g, ok := m.Match("bcd.com.evil."); ok {
		t.Fatalf("Match(suffix spoof) = (%q, %v), want miss", g, ok)
	}
}

func TestParseMixedLaterRulesAndCompileOrderWin(t *testing.T) {
	sets, err := ParseMixed(strings.NewReader(`
dup.example cn
dup.example foreign
kw.example cn
a.example cn
b.example foreign
a.example cn
keyword:pick cn
keyword:pick foreign
regexp:^r[0-9]\.x$ cn
regexp:^r[0-9]\.x$ foreign
same.example cn
`))
	if err != nil {
		t.Fatalf("ParseMixed: %v", err)
	}
	m := Compile(sets...)
	for qname, want := range map[string]config.Group{
		"dup.example.":  config.GroupForeign,
		"a.example.":    config.GroupCN,
		"b.example.":    config.GroupForeign,
		"pick-me.test.": config.GroupForeign,
		"r1.x.":         config.GroupForeign,
		"same.example.": config.GroupCN,
	} {
		if got, ok := m.Match(qname); !ok || got != want {
			t.Errorf("Match(%q) = (%q, %v), want (%q, true)", qname, got, ok, want)
		}
	}

	legacyForeign, err := Parse(strings.NewReader("mixorder.example\nsame.example\n"), config.GroupForeign)
	if err != nil {
		t.Fatal(err)
	}
	legacyCN, err := Parse(strings.NewReader("mixorder.example\n"), config.GroupCN)
	if err != nil {
		t.Fatal(err)
	}
	overriddenSets := append([]*RuleSet{legacyForeign}, sets...)
	overridden := Compile(overriddenSets...)
	if got, ok := overridden.Match("same.example."); !ok || got != config.GroupCN {
		t.Fatalf("later mixed rule = (%q, %v), want cn", got, ok)
	}
	if got, ok := overridden.Match("mixorder.example."); !ok || got != config.GroupForeign {
		t.Fatalf("earlier legacy rule should still match, got (%q, %v)", got, ok)
	}
	all := append(append([]*RuleSet{}, sets...), legacyCN)
	overriding := Compile(all...)
	if got, ok := overriding.Match("mixorder.example."); !ok || got != config.GroupCN {
		t.Fatalf("later legacy rule = (%q, %v), want cn", got, ok)
	}
}

func TestParseMixedRejectsInvalidLines(t *testing.T) {
	cases := []struct {
		name  string
		input string
		line  string
	}{
		{"missing group", "acb.com\n", "line 1"},
		{"unknown group", "acb.com xyz\n", "line 1"},
		{"extra field before group", "acb.com cn extra\n", "line 1"},
		{"empty rule", "  cn  \n", "line 1"},
		{"invalid domain", "bad domain cn\n", "line 1"},
		{"invalid full", "full:*.a.com cn\n", "line 1"},
		{"keyword with spaces", "keyword:foo bar cn\n", "line 1"},
		{"invalid regexp", "regexp:[unclosed cn\n", "line 1"},
		{"regexp missing group", "regexp:^a$\n", "line 1"},
		{"regexp bad group", "regexp:^a$ xyz\n", "line 1"},
		{"error line number", "\n# comment\nacb.com cn\nbad line\n", "line 4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseMixed(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("ParseMixed(%q) succeeded, want error", tc.input)
			}
			if !strings.Contains(err.Error(), tc.line) {
				t.Fatalf("error %q does not mention %q", err, tc.line)
			}
		})
	}
}

func TestParseMixedCapsRegexpRulesAcrossBlocks(t *testing.T) {
	var many strings.Builder
	for i := 0; i <= maxRegexpsPerSet; i++ {
		group := "cn"
		if i%2 == 1 {
			group = "foreign"
		}
		fmt.Fprintf(&many, "regexp:^a%d$ %s\n", i, group)
	}
	if _, err := ParseMixed(strings.NewReader(many.String())); err == nil {
		t.Fatal("expected error when mixed regexp count exceeds maxRegexpsPerSet")
	}
}

func TestParseMixedValidatesRegexpBeforeTotalCap(t *testing.T) {
	var many strings.Builder
	for i := 0; i < maxRegexpsPerSet; i++ {
		group := "cn"
		if i%2 == 1 {
			group = "foreign"
		}
		fmt.Fprintf(&many, "regexp:^a%d$ %s\n", i, group)
	}
	many.WriteString("regexp:[unclosed cn\n")
	_, err := ParseMixed(strings.NewReader(many.String()))
	if err == nil {
		t.Fatal("expected error for invalid regexp at the cap boundary")
	}
	if !strings.Contains(err.Error(), "invalid regexp") || !strings.Contains(err.Error(), "line 10001") {
		t.Fatalf("error = %v, want invalid regexp at line 10001", err)
	}
}

func TestParseMixedEmptyAndLoadFileMixed(t *testing.T) {
	empty, err := ParseMixed(strings.NewReader("# only comments\n\n"))
	if err != nil {
		t.Fatalf("ParseMixed empty: %v", err)
	}
	if len(empty) != 0 || Compile(empty...).Len() != 0 {
		t.Fatalf("empty mixed list = %v, want no rules", empty)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "mixed.txt")
	content := []byte("acb.com cn\nbcd.com foreign\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sets, sum, err := LoadFileMixed(path)
	if err != nil {
		t.Fatalf("LoadFileMixed: %v", err)
	}
	if want := sha256.Sum256(content); sum != want {
		t.Fatalf("sum = %x, want %x", sum, want)
	}
	m := Compile(sets...)
	if got, ok := m.Match("www.acb.com."); !ok || got != config.GroupCN {
		t.Fatalf("Match(acb) = (%q, %v), want cn", got, ok)
	}
	if got, ok := m.Match("bcd.com."); !ok || got != config.GroupForeign {
		t.Fatalf("Match(bcd) = (%q, %v), want foreign", got, ok)
	}

	if _, _, err := LoadFileMixed(dir); err == nil {
		t.Fatal("LoadFileMixed accepted a directory")
	}
	if _, _, err := LoadFileMixed(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("LoadFileMixed accepted a missing file")
	}
}
