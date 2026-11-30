// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// CommandRule is one entry of the top-level commands: list. Its append and
// overwrite sections have exactly the schema and semantics of the top-level
// ones, but apply only to invocations matching one of the Match patterns, and
// they are layered on top of the top-level sections (so an overwrite here
// replaces the list as it stands after the workspace-wide overrides).
//
// A pattern is a whitespace-separated list of words matched one-to-one
// against the invocation's words: the profile name followed by the arguments
// the user typed (before forced_append args and the entrypoint prefix are
// added). Each word is a glob over one whole argument (*, ?, [...], with \
// escaping a metacharacter); unlike path.Match, * and ? also match "/". The
// standalone word ** matches zero or more whole arguments and may appear at
// most once, never as the first word. Without ** the match is exact:
// "make www-preview" does not match "make www-preview deploy".
//
// Command rules can only narrow where an override applies, so they add no
// privilege over the top-level sections: the file is honored only for a
// registered workspace, it is ro-bound during the run, and the sandboxed tool
// cannot influence the argv pshield matched against. Hooks are the exception
// (host commands), which is why they also need approval (see Hooks).
type CommandRule struct {
	Match     StringList `yaml:"match"`
	Append    Section    `yaml:"append"`
	Overwrite Section    `yaml:"overwrite"`
	Hooks     *Hooks     `yaml:"hooks"`

	file string // the config file the rule is in, for messages
}

// Overrides returns the rule's append and overwrite sections as a Config with
// no commands of its own: the layer the launcher applies after the top-level
// overrides.
func (r *CommandRule) Overrides() *Config {
	return &Config{Append: r.Append, Overwrite: r.Overwrite}
}

// MatchRule returns the first command rule (in file order) with a pattern
// matching toolName followed by args, and that pattern, or (nil, "").
func (c *Config) MatchRule(toolName string, args []string) (*CommandRule, string) {
	argv := append([]string{toolName}, args...)
	for i := range c.Commands {
		r := &c.Commands[i]
		for _, pattern := range r.Match {
			p, err := compileCommandPattern(pattern)
			if err != nil {
				// Validated at load time; a pattern that fails here never matches.
				continue
			}
			if p.match(argv) {
				return r, pattern
			}
		}
	}
	return nil, ""
}

// commandPattern is a compiled match pattern: the words before and after the
// optional ** (rest is false and suffix empty when there is none).
type commandPattern struct {
	prefix []*regexp.Regexp
	rest   bool
	suffix []*regexp.Regexp
}

func (p *commandPattern) match(argv []string) bool {
	if !p.rest {
		return len(argv) == len(p.prefix) && matchWords(p.prefix, argv)
	}
	if len(argv) < len(p.prefix)+len(p.suffix) {
		return false
	}
	return matchWords(p.prefix, argv[:len(p.prefix)]) &&
		matchWords(p.suffix, argv[len(argv)-len(p.suffix):])
}

func matchWords(words []*regexp.Regexp, argv []string) bool {
	for i, w := range words {
		if !w.MatchString(argv[i]) {
			return false
		}
	}
	return true
}

// compileCommandPattern parses a commands[].match pattern.
func compileCommandPattern(pattern string) (*commandPattern, error) {
	words := strings.Fields(pattern)
	if len(words) == 0 {
		return nil, fmt.Errorf("empty pattern")
	}
	if words[0] == "**" {
		return nil, fmt.Errorf("pattern %q: the first word names the tool and cannot be **", pattern)
	}
	p := &commandPattern{}
	for _, w := range words {
		if w == "**" {
			if p.rest {
				return nil, fmt.Errorf("pattern %q: ** may appear at most once", pattern)
			}
			p.rest = true
			continue
		}
		if strings.Contains(w, "**") {
			return nil, fmt.Errorf("pattern %q: ** must be a word of its own (it matches whole arguments)", pattern)
		}
		re, err := globWordRegexp(w)
		if err != nil {
			return nil, fmt.Errorf("pattern %q: word %q: %w", pattern, w, err)
		}
		if p.rest {
			p.suffix = append(p.suffix, re)
		} else {
			p.prefix = append(p.prefix, re)
		}
	}
	return p, nil
}

// globWordRegexp translates one glob word into an anchored regexp: * matches
// any run of characters, ? any single character (both including "/"),
// [...] / [!...] / [^...] a character class, and \ makes the next character
// literal.
func globWordRegexp(w string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString(`^(?s:`)
	rs := []rune(w)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; r {
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		case '\\':
			if i+1 == len(rs) {
				return nil, fmt.Errorf("trailing \\")
			}
			i++
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		case '[':
			end, class, err := globClass(rs, i)
			if err != nil {
				return nil, err
			}
			b.WriteString(class)
			i = end
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString(`)$`)
	return regexp.Compile(b.String())
}

// globClass translates the character class starting at rs[start] == '[' and
// returns the index of its closing ']' and the regexp class. A ']' right after
// the opening (or after its negation) is literal, as in filepath.Match.
func globClass(rs []rune, start int) (int, string, error) {
	var b strings.Builder
	b.WriteByte('[')
	i := start + 1
	if i < len(rs) && (rs[i] == '!' || rs[i] == '^') {
		b.WriteByte('^')
		i++
	}
	first := true
	for ; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == ']' && !first:
			b.WriteByte(']')
			return i, b.String(), nil
		case r == '\\':
			if i+1 == len(rs) {
				return 0, "", fmt.Errorf("trailing \\")
			}
			i++
			b.WriteString(classRune(rs[i]))
		case r == '-' && !first && i+1 < len(rs) && rs[i+1] != ']':
			b.WriteByte('-')
		default:
			b.WriteString(classRune(r))
		}
		first = false
	}
	return 0, "", fmt.Errorf("unterminated character class")
}

// classRune escapes a rune for use as a literal inside a regexp class.
func classRune(r rune) string {
	if unicode.IsPunct(r) || unicode.IsSymbol(r) {
		return `\` + string(r)
	}
	return string(r)
}
