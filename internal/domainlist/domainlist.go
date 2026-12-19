// Package domainlist parses, compiles, and matches domain routing lists
// compatible with plain domain lists and v2ray-rules-dat text files.
package domainlist

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"gooddns/internal/config"
)

const (
	// MaxListBytes caps the size of a local or downloaded domain list file so a
	// huge response cannot exhaust process memory while comfortably fitting
	// community lists such as direct-list.txt.
	MaxListBytes = 32 << 20

	maxRegexpLen     = 1024
	maxRegexpsPerSet = 10000
)

// RuleSet holds parsed domain routing rules for one upstream group.
type RuleSet struct {
	group    config.Group
	exact    []string
	suffix   []string
	keywords []string
	regexps  []*regexp.Regexp
	count    int
}

// Len returns the number of rules in the set. A nil RuleSet returns 0.
func (r *RuleSet) Len() int {
	if r == nil {
		return 0
	}
	return r.count
}

// Group returns the upstream group associated with the RuleSet.
func (r *RuleSet) Group() config.Group {
	if r == nil {
		return ""
	}
	return r.group
}

type keywordRule struct {
	substr string
	group  config.Group
}

type regexpRule struct {
	re    *regexp.Regexp
	group config.Group
}

// Matcher is an immutable compiled matcher across one or more RuleSets.
type Matcher struct {
	exact    map[string]config.Group
	suffix   map[string]config.Group
	keywords []keywordRule
	regexps  []regexpRule
	count    int
}

// Compile compiles rule sets in configuration order. When rules tie on
// precedence, sets appearing later in the slice override earlier ones.
func Compile(sets ...*RuleSet) *Matcher {
	var exactCount, suffixCount, kwCount, reCount int
	for _, s := range sets {
		if s == nil {
			continue
		}
		exactCount += len(s.exact)
		suffixCount += len(s.suffix)
		kwCount += len(s.keywords)
		reCount += len(s.regexps)
	}
	m := &Matcher{
		exact:    make(map[string]config.Group, exactCount),
		suffix:   make(map[string]config.Group, suffixCount),
		keywords: make([]keywordRule, 0, kwCount),
		regexps:  make([]regexpRule, 0, reCount),
	}
	for _, s := range sets {
		if s == nil {
			continue
		}
		for _, d := range s.exact {
			m.exact[d] = s.group
		}
		for _, d := range s.suffix {
			m.suffix[d] = s.group
		}
		for _, kw := range s.keywords {
			m.keywords = append(m.keywords, keywordRule{substr: kw, group: s.group})
		}
		for _, re := range s.regexps {
			m.regexps = append(m.regexps, regexpRule{re: re, group: s.group})
		}
	}
	m.count = len(m.exact) + len(m.suffix) + len(m.keywords) + len(m.regexps)
	return m
}

// Len returns the number of compiled rules in m. A nil Matcher returns 0.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return m.count
}

// Match returns the forced group for qname, if any. Precedence is:
// full exact match > longest domain suffix > keyword > regexp, with later sets
// winning ties within the same precedence level.
func (m *Matcher) Match(qname string) (config.Group, bool) {
	if m == nil || m.count == 0 {
		return "", false
	}
	name := normalizeQueryName(qname)
	if name == "" {
		return "", false
	}
	if len(m.exact) > 0 {
		if g, ok := m.exact[name]; ok {
			return g, true
		}
	}
	if len(m.suffix) > 0 {
		for rem := name; ; {
			if g, ok := m.suffix[rem]; ok {
				return g, true
			}
			idx := nextUnescapedDot(rem)
			if idx < 0 {
				break
			}
			rem = rem[idx+1:]
		}
	}
	for i := len(m.keywords) - 1; i >= 0; i-- {
		if strings.Contains(name, m.keywords[i].substr) {
			return m.keywords[i].group, true
		}
	}
	for i := len(m.regexps) - 1; i >= 0; i-- {
		if m.regexps[i].re.MatchString(name) {
			return m.regexps[i].group, true
		}
	}
	return "", false
}

func isEscapedAt(s string, pos int) bool {
	backslashes := 0
	for i := pos - 1; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func trimRootDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' && !isEscapedAt(s, len(s)-1) {
		return s[:len(s)-1]
	}
	return s
}

func nextUnescapedDot(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' && !isEscapedAt(s, i) {
			return i
		}
	}
	return -1
}

func normalizeQueryName(qname string) string {
	name := trimRootDot(qname)
	if name == "" {
		return ""
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			b := []byte(name)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return name
}

func normalizeSuffixRule(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(s)
}

type ruleSeen struct {
	exact   map[string]struct{}
	suffix  map[string]struct{}
	keyword map[string]struct{}
	regexp  map[string]struct{}
}

func newRuleSeen() *ruleSeen {
	return &ruleSeen{
		exact:   make(map[string]struct{}),
		suffix:  make(map[string]struct{}),
		keyword: make(map[string]struct{}),
		regexp:  make(map[string]struct{}),
	}
}

// Parse parses domain routing rules from r for the given upstream group.
func Parse(r io.Reader, group config.Group) (*RuleSet, error) {
	if group != config.GroupCN && group != config.GroupForeign {
		return nil, fmt.Errorf("invalid domain list group %q", group)
	}
	rs := &RuleSet{group: group}
	seen := newRuleSeen()
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if err := rs.addRuleLine(trimmed, lineNo, seen); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read domain list: %w", err)
	}
	return rs, nil
}

// ParseMixed parses a list whose every rule line carries its own upstream
// group: "<rule> <cn|foreign>". The returned RuleSets hold contiguous lines
// with the same group in file order, so Compile's later-wins precedence matches
// the order of the lines in the file.
func ParseMixed(r io.Reader) ([]*RuleSet, error) {
	var sets []*RuleSet
	var current *RuleSet
	var seen *ruleSeen
	regexpCount := 0
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		rule, group, err := splitMixedLine(trimmed, lineNo)
		if err != nil {
			return nil, err
		}
		if current == nil || current.group != group {
			current = &RuleSet{group: group}
			sets = append(sets, current)
			seen = newRuleSeen()
		}
		beforeRegexps := len(current.regexps)
		if err := current.addRuleLine(rule, lineNo, seen); err != nil {
			return nil, err
		}
		// Enforce the regexp cap across all blocks only after the line itself
		// validated and compiled, so an invalid pattern reports its real error
		// rather than a misleading cap error.
		if len(current.regexps) > beforeRegexps {
			regexpCount++
			if regexpCount > maxRegexpsPerSet {
				return nil, fmt.Errorf("line %d: too many regexp rules (max %d)", lineNo, maxRegexpsPerSet)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read domain list: %w", err)
	}
	return sets, nil
}

// splitMixedLine splits a "<rule> <group>" line. Non-regexp lines strip an
// inline comment first, letting comments follow the group; regexp lines keep
// '#' because it can be part of the pattern.
func splitMixedLine(trimmed string, lineNo int) (string, config.Group, error) {
	if !strings.HasPrefix(trimmed, "regexp:") {
		if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
	}
	idx := strings.LastIndexFunc(trimmed, unicode.IsSpace)
	if idx < 0 {
		return "", "", fmt.Errorf("line %d: mixed domain list line must end with cn or foreign", lineNo)
	}
	_, size := utf8.DecodeRuneInString(trimmed[idx:])
	rule := strings.TrimSpace(trimmed[:idx])
	groupText := trimmed[idx+size:]
	var group config.Group
	switch config.Group(groupText) {
	case config.GroupCN:
		group = config.GroupCN
	case config.GroupForeign:
		group = config.GroupForeign
	default:
		return "", "", fmt.Errorf("line %d: invalid mixed domain list group %q (want \"cn\" or \"foreign\")", lineNo, groupText)
	}
	if rule == "" {
		return "", "", fmt.Errorf("line %d: missing rule before group %q", lineNo, groupText)
	}
	return rule, group, nil
}

// addRuleLine adds one already-trimmed rule line to rs. seen tracks rules
// already present in the current logical list segment for deduplication;
// regexp lines keep '#' so it can appear in patterns.
func (rs *RuleSet) addRuleLine(trimmed string, lineNo int, seen *ruleSeen) error {
	if strings.HasPrefix(trimmed, "regexp:") {
		pat := strings.TrimSpace(strings.TrimPrefix(trimmed, "regexp:"))
		if pat == "" {
			return fmt.Errorf("line %d: empty regexp pattern", lineNo)
		}
		if len(pat) > maxRegexpLen {
			return fmt.Errorf("line %d: regexp pattern exceeds %d bytes", lineNo, maxRegexpLen)
		}
		if _, dup := seen.regexp[pat]; dup {
			return nil
		}
		if len(rs.regexps) >= maxRegexpsPerSet {
			return fmt.Errorf("line %d: too many regexp rules (max %d)", lineNo, maxRegexpsPerSet)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("line %d: invalid regexp %q: %w", lineNo, pat, err)
		}
		seen.regexp[pat] = struct{}{}
		rs.regexps = append(rs.regexps, re)
		rs.count++
		return nil
	}

	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
		if trimmed == "" {
			return nil
		}
	}

	kind, val, hasColon := strings.Cut(trimmed, ":")
	if !hasColon {
		d := normalizeSuffixRule(trimmed)
		if !isValidDomain(d) {
			return fmt.Errorf("line %d: invalid domain %q", lineNo, trimmed)
		}
		if _, dup := seen.suffix[d]; dup {
			return nil
		}
		seen.suffix[d] = struct{}{}
		rs.suffix = append(rs.suffix, d)
		rs.count++
		return nil
	}

	switch kind {
	case "domain":
		d := normalizeSuffixRule(val)
		if !isValidDomain(d) {
			return fmt.Errorf("line %d: invalid domain %q", lineNo, val)
		}
		if _, dup := seen.suffix[d]; dup {
			return nil
		}
		seen.suffix[d] = struct{}{}
		rs.suffix = append(rs.suffix, d)
		rs.count++
	case "full":
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(val), "."))
		if !isValidDomain(d) {
			return fmt.Errorf("line %d: invalid full domain %q", lineNo, val)
		}
		if _, dup := seen.exact[d]; dup {
			return nil
		}
		seen.exact[d] = struct{}{}
		rs.exact = append(rs.exact, d)
		rs.count++
	case "keyword":
		kw := strings.ToLower(strings.TrimSpace(val))
		if kw == "" || strings.ContainsAny(kw, " \t") {
			return fmt.Errorf("line %d: invalid keyword %q", lineNo, val)
		}
		if _, dup := seen.keyword[kw]; dup {
			return nil
		}
		seen.keyword[kw] = struct{}{}
		rs.keywords = append(rs.keywords, kw)
		rs.count++
	default:
		return fmt.Errorf("line %d: unsupported rule prefix %q", lineNo, kind)
	}
	return nil
}

func isValidDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	start := 0
	for i := 0; i <= len(d); i++ {
		if i < len(d) && d[i] != '.' {
			c := d[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
			continue
		}
		labelLen := i - start
		if labelLen == 0 || labelLen > 63 {
			return false
		}
		start = i + 1
	}
	return true
}

func readListFile(path string) ([]byte, [32]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer f.Close()

	if info, err := f.Stat(); err == nil && info.IsDir() {
		return nil, [32]byte{}, fmt.Errorf("domain list path %q is a directory", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxListBytes+1))
	if err != nil {
		return nil, [32]byte{}, err
	}
	if len(raw) > MaxListBytes {
		return nil, [32]byte{}, fmt.Errorf("domain list exceeds %d bytes", MaxListBytes)
	}
	return raw, sha256.Sum256(raw), nil
}

// LoadFile reads, hashes, and parses a domain list file bounded by MaxListBytes.
func LoadFile(path string, group config.Group) (*RuleSet, [32]byte, error) {
	raw, sum, err := readListFile(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	rs, err := Parse(bytes.NewReader(raw), group)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return rs, sum, nil
}

// LoadFileMixed reads, hashes, and parses a mixed domain list file whose lines
// end with their own cn or foreign group.
func LoadFileMixed(path string) ([]*RuleSet, [32]byte, error) {
	raw, sum, err := readListFile(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	sets, err := ParseMixed(bytes.NewReader(raw))
	if err != nil {
		return nil, [32]byte{}, err
	}
	return sets, sum, nil
}

// WriteFile atomically replaces path with data without following symlinks on
// the temporary staging file.
func WriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if info, err := os.Lstat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("domain list path %q is a directory", path)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			slog.Warn("replacing a symlink at the domain list path; point the setting at the real file",
				"path", path)
		} else {
			mode = info.Mode().Perm()
		}
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err = f.Close(); err != nil {
		cleanup()
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err == nil {
		if err = d.Sync(); err != nil {
			slog.Warn("sync domain list directory", "path", filepath.Dir(path), "error", err)
		}
		_ = d.Close()
	}
	return nil
}
