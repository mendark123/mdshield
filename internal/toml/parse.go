// Package toml is a small, dependency-free TOML v1.0 parser.
//
// Supported: comments, bare/quoted/dotted keys, [tables], [[arrays of tables]],
// basic and literal strings (single- and multi-line), integers (dec/hex/oct/bin,
// underscores), floats, booleans, arrays (multi-line, trailing comma) and
// inline tables. Not supported: date/time values (rejected with an error).
//
// The parser is intentionally strict: duplicate keys and redefined tables are
// errors, so configuration typos surface early instead of being ignored.
package toml

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Error is a parse error with a 1-based line number.
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

type parser struct {
	s        string
	pos      int
	line     int
	root     map[string]any
	cur      map[string]any
	explicit map[string]bool // explicitly defined table paths ("a.b")
}

// Parse parses TOML data into nested maps. Values are string, int64,
// float64, bool, []any and map[string]any.
func Parse(data []byte) (result map[string]any, err error) {
	if !utf8.Valid(data) {
		return nil, &Error{Line: 1, Msg: "file is not valid UTF-8"}
	}
	p := &parser{s: string(data), line: 1, root: map[string]any{}, explicit: map[string]bool{}}
	p.cur = p.root
	defer func() {
		if r := recover(); r != nil {
			if pe, ok := r.(*Error); ok {
				result, err = nil, pe
				return
			}
			panic(r)
		}
	}()
	p.parse()
	return p.root, nil
}

func (p *parser) fail(format string, a ...any) {
	panic(&Error{Line: p.line, Msg: fmt.Sprintf(format, a...)})
}

func (p *parser) eof() bool { return p.pos >= len(p.s) }

func (p *parser) peek(off int) byte {
	if p.pos+off < len(p.s) {
		return p.s[p.pos+off]
	}
	return 0
}

func (p *parser) skipSpace() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *parser) skipComment() {
	if !p.eof() && p.s[p.pos] == '#' {
		for !p.eof() && p.s[p.pos] != '\n' {
			p.pos++
		}
	}
}

// skipBlank skips whitespace, newlines and comments.
func (p *parser) skipBlank() {
	for {
		p.skipSpace()
		p.skipComment()
		if p.eof() {
			return
		}
		switch p.s[p.pos] {
		case '\n':
			p.pos++
			p.line++
		case '\r':
			if p.peek(1) == '\n' {
				p.pos += 2
				p.line++
			} else {
				p.fail("unexpected carriage return")
			}
		default:
			return
		}
	}
}

func (p *parser) endOfLine() {
	p.skipSpace()
	p.skipComment()
	if p.eof() {
		return
	}
	if p.s[p.pos] == '\n' {
		p.pos++
		p.line++
		return
	}
	if p.s[p.pos] == '\r' && p.peek(1) == '\n' {
		p.pos += 2
		p.line++
		return
	}
	p.fail("expected end of line, found %q", p.s[p.pos])
}

func (p *parser) parse() {
	for {
		p.skipBlank()
		if p.eof() {
			return
		}
		if p.s[p.pos] == '[' {
			if p.peek(1) == '[' {
				p.pos += 2
				p.skipSpace()
				keys := p.parseKeyPath()
				p.skipSpace()
				if !strings.HasPrefix(p.s[p.pos:], "]]") {
					p.fail("expected ']]' to close array-of-tables header")
				}
				p.pos += 2
				p.cur = p.arrayTable(keys)
			} else {
				p.pos++
				p.skipSpace()
				keys := p.parseKeyPath()
				p.skipSpace()
				if p.eof() || p.s[p.pos] != ']' {
					p.fail("expected ']' to close table header")
				}
				p.pos++
				p.cur = p.table(keys)
			}
			p.endOfLine()
			continue
		}
		p.parseKeyValue(p.cur)
		p.endOfLine()
	}
}

func isBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *parser) parseKey() string {
	if p.eof() {
		p.fail("expected key")
	}
	switch p.s[p.pos] {
	case '"':
		return p.basicString()
	case '\'':
		return p.literalString()
	}
	start := p.pos
	for !p.eof() && isBare(p.s[p.pos]) {
		p.pos++
	}
	if start == p.pos {
		p.fail("invalid key character %q", p.s[p.pos])
	}
	return p.s[start:p.pos]
}

func (p *parser) parseKeyPath() []string {
	keys := []string{p.parseKey()}
	for {
		p.skipSpace()
		if p.eof() || p.s[p.pos] != '.' {
			return keys
		}
		p.pos++
		p.skipSpace()
		keys = append(keys, p.parseKey())
	}
}

func (p *parser) parseKeyValue(into map[string]any) {
	keys := p.parseKeyPath()
	p.skipSpace()
	if p.eof() || p.s[p.pos] != '=' {
		p.fail("expected '=' after key %q", strings.Join(keys, "."))
	}
	p.pos++
	p.skipSpace()
	val := p.parseValue()
	m := into
	for _, k := range keys[:len(keys)-1] {
		switch v := m[k].(type) {
		case nil:
			n := map[string]any{}
			m[k] = n
			m = n
		case map[string]any:
			m = v
		default:
			p.fail("key %q is already defined as a value", k)
		}
	}
	last := keys[len(keys)-1]
	if _, exists := m[last]; exists {
		p.fail("duplicate key %q", strings.Join(keys, "."))
	}
	m[last] = val
}

// descend walks/creates intermediate tables for a header path.
func (p *parser) descend(keys []string) map[string]any {
	m := p.root
	for _, k := range keys {
		switch v := m[k].(type) {
		case nil:
			n := map[string]any{}
			m[k] = n
			m = n
		case map[string]any:
			m = v
		case []any:
			if len(v) == 0 {
				p.fail("cannot extend %q", k)
			}
			last, ok := v[len(v)-1].(map[string]any)
			if !ok {
				p.fail("key %q is a static array, not an array of tables", k)
			}
			m = last
		default:
			p.fail("key %q is already defined as a value", k)
		}
	}
	return m
}

func (p *parser) table(keys []string) map[string]any {
	path := strings.Join(keys, "\x00")
	if p.explicit[path] {
		p.fail("table [%s] defined more than once", strings.Join(keys, "."))
	}
	p.explicit[path] = true
	parent := p.descend(keys[:len(keys)-1])
	last := keys[len(keys)-1]
	switch v := parent[last].(type) {
	case nil:
		n := map[string]any{}
		parent[last] = n
		return n
	case map[string]any:
		return v
	default:
		p.fail("key %q is already defined and is not a table", last)
	}
	return nil
}

func (p *parser) arrayTable(keys []string) map[string]any {
	parent := p.descend(keys[:len(keys)-1])
	last := keys[len(keys)-1]
	n := map[string]any{}
	switch v := parent[last].(type) {
	case nil:
		parent[last] = []any{n}
	case []any:
		if len(v) > 0 {
			if _, ok := v[0].(map[string]any); !ok {
				p.fail("key %q is a static array, not an array of tables", last)
			}
		}
		parent[last] = append(v, n)
	default:
		p.fail("key %q is already defined and is not an array of tables", last)
	}
	// Sub-tables of a new array element may be defined again.
	prefix := strings.Join(keys, "\x00") + "\x00"
	for k := range p.explicit {
		if strings.HasPrefix(k, prefix) {
			delete(p.explicit, k)
		}
	}
	return n
}

func (p *parser) parseValue() any {
	if p.eof() {
		p.fail("expected value")
	}
	c := p.s[p.pos]
	switch {
	case c == '"':
		if strings.HasPrefix(p.s[p.pos:], `"""`) {
			return p.multiBasicString()
		}
		return p.basicString()
	case c == '\'':
		if strings.HasPrefix(p.s[p.pos:], `'''`) {
			return p.multiLiteralString()
		}
		return p.literalString()
	case c == '[':
		return p.array()
	case c == '{':
		return p.inlineTable()
	case strings.HasPrefix(p.s[p.pos:], "true") && !p.bareAt(p.pos+4):
		p.pos += 4
		return true
	case strings.HasPrefix(p.s[p.pos:], "false") && !p.bareAt(p.pos+5):
		p.pos += 5
		return false
	}
	return p.number()
}

func (p *parser) bareAt(i int) bool { return i < len(p.s) && isBare(p.s[i]) }

func (p *parser) number() any {
	start := p.pos
	for !p.eof() {
		c := p.s[p.pos]
		if isBare(c) || c == '.' || c == '+' || c == ':' {
			p.pos++
			continue
		}
		break
	}
	tok := p.s[start:p.pos]
	if tok == "" {
		p.fail("invalid value starting with %q", p.s[start])
	}
	if strings.ContainsAny(tok, ":") || (len(tok) >= 10 && tok[4] == '-' && tok[7] == '-') {
		p.fail("date/time values are not supported (%q); use a string", tok)
	}
	switch tok {
	case "inf", "+inf", "-inf", "nan", "+nan", "-nan":
		p.fail("inf/nan are not supported")
	}
	isFloat := !strings.HasPrefix(tok, "0x") && strings.ContainsAny(tok, ".eE")
	if isFloat {
		f, err := strconv.ParseFloat(strings.ReplaceAll(tok, "_", ""), 64)
		if err != nil {
			p.fail("invalid float %q", tok)
		}
		return f
	}
	if len(tok) > 1 && tok[0] == '0' && tok[1] >= '0' && tok[1] <= '9' {
		p.fail("leading zeros are not allowed in %q", tok)
	}
	n, err := strconv.ParseInt(tok, 0, 64)
	if err != nil {
		p.fail("invalid value %q (strings must be quoted)", tok)
	}
	return n
}

func (p *parser) array() []any {
	p.pos++ // [
	out := []any{}
	for {
		p.skipBlank()
		if p.eof() {
			p.fail("unterminated array")
		}
		if p.s[p.pos] == ']' {
			p.pos++
			return out
		}
		out = append(out, p.parseValue())
		p.skipBlank()
		if p.eof() {
			p.fail("unterminated array")
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out
		default:
			p.fail("expected ',' or ']' in array, found %q", p.s[p.pos])
		}
	}
}

func (p *parser) inlineTable() map[string]any {
	p.pos++ // {
	out := map[string]any{}
	p.skipSpace()
	if !p.eof() && p.s[p.pos] == '}' {
		p.pos++
		return out
	}
	for {
		p.skipSpace()
		p.parseKeyValue(out)
		p.skipSpace()
		if p.eof() {
			p.fail("unterminated inline table")
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return out
		default:
			p.fail("expected ',' or '}' in inline table, found %q", p.s[p.pos])
		}
	}
}

func (p *parser) literalString() string {
	p.pos++ // '
	start := p.pos
	for !p.eof() && p.s[p.pos] != '\'' {
		if p.s[p.pos] == '\n' {
			p.fail("newline in single-line string")
		}
		p.pos++
	}
	if p.eof() {
		p.fail("unterminated string")
	}
	s := p.s[start:p.pos]
	p.pos++
	return s
}

func (p *parser) multiLiteralString() string {
	p.pos += 3
	if strings.HasPrefix(p.s[p.pos:], "\r\n") {
		p.pos += 2
		p.line++
	} else if p.peek(0) == '\n' {
		p.pos++
		p.line++
	}
	end := strings.Index(p.s[p.pos:], "'''")
	if end < 0 {
		p.fail("unterminated multi-line string")
	}
	// Allow up to two quotes directly before the closing delimiter.
	for i := 0; i < 2 && p.pos+end+3 < len(p.s) && p.s[p.pos+end+3] == '\''; i++ {
		end++
	}
	s := p.s[p.pos : p.pos+end]
	p.line += strings.Count(s, "\n")
	p.pos += end + 3
	return s
}

func (p *parser) escape(b *strings.Builder) {
	p.pos++ // backslash
	if p.eof() {
		p.fail("unterminated escape sequence")
	}
	c := p.s[p.pos]
	p.pos++
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case 'e':
		b.WriteByte(0x1b)
	case '"':
		b.WriteByte('"')
	case '\\':
		b.WriteByte('\\')
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.pos+n > len(p.s) {
			p.fail("short unicode escape")
		}
		v, err := strconv.ParseUint(p.s[p.pos:p.pos+n], 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			p.fail("invalid unicode escape")
		}
		b.WriteRune(rune(v))
		p.pos += n
	default:
		p.fail(`invalid escape "\%c" in double-quoted string; for regular expressions use single quotes: 'like\s+this'`, c)
	}
}

func (p *parser) basicString() string {
	p.pos++ // "
	var b strings.Builder
	for {
		if p.eof() {
			p.fail("unterminated string")
		}
		c := p.s[p.pos]
		switch c {
		case '"':
			p.pos++
			return b.String()
		case '\\':
			p.escape(&b)
		case '\n':
			p.fail("newline in single-line string")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

func (p *parser) multiBasicString() string {
	p.pos += 3
	if strings.HasPrefix(p.s[p.pos:], "\r\n") {
		p.pos += 2
		p.line++
	} else if p.peek(0) == '\n' {
		p.pos++
		p.line++
	}
	var b strings.Builder
	for {
		if p.eof() {
			p.fail("unterminated multi-line string")
		}
		if strings.HasPrefix(p.s[p.pos:], `"""`) {
			p.pos += 3
			for i := 0; i < 2 && p.peek(0) == '"'; i++ {
				b.WriteByte('"')
				p.pos++
			}
			return b.String()
		}
		c := p.s[p.pos]
		if c == '\\' {
			// line-ending backslash: trim newline and following whitespace
			j := p.pos + 1
			for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t') {
				j++
			}
			if j < len(p.s) && (p.s[j] == '\n' || p.s[j] == '\r') {
				p.pos = j
				for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t' || p.s[p.pos] == '\n' || p.s[p.pos] == '\r') {
					if p.s[p.pos] == '\n' {
						p.line++
					}
					p.pos++
				}
				continue
			}
			p.escape(&b)
			continue
		}
		if c == '\n' {
			p.line++
		}
		b.WriteByte(c)
		p.pos++
	}
}
