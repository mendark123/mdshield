// Package cfgform turns mdshield.toml into a form, CSF-style: one field per
// setting, grouped by section, with the explanations taken from the
// comments in the file. Saving changes only the values that changed, in
// place, so the comments and the layout of the file stay as they were.
package cfgform

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/toml"
)

// Kind is how a setting is edited.
type Kind string

const (
	Bool     Kind = "bool"
	Int      Kind = "int"
	Text     Kind = "text"
	Duration Kind = "duration"
	Choice   Kind = "choice"
	Inline   Kind = "inline" // list written on one line: "22, 80, 443"
	Lines    Kind = "lines"  // list with one entry per line (paths, regexes)
)

// Help is a piece of explanation: prose, or example lines kept as written.
type Help struct {
	Code bool
	Text string
}

// Field is one setting.
type Field struct {
	Section  string
	Key      string
	Kind     Kind
	Value    string // as shown in the form
	Orig     string // as it is in the file
	Default  string
	Options  []string
	Note     string // the comment at the end of the setting's line
	InFile   bool
	ReadOnly bool
	Error    string
}

// Name is the setting's full name, e.g. "ports.tcp_in".
func (f Field) Name() string { return f.Section + "." + f.Key }

// Changed reports whether the value differs from the built-in default.
func (f Field) Changed() bool { return f.Value != f.Default }

// Group is a run of settings with no blank line between them, under the
// comment that explains them.
type Group struct {
	Help   []Help
	Fields []Field
}

// Section is one [table] of the file.
type Section struct {
	Name   string
	Intro  []Help
	Groups []Group
	Note   string // settings the form cannot edit, edited in the text file
}

// Title is the section's name for people.
func (s Section) Title() string { return titles[s.Name] }

// Form is the whole file as a form.
type Form struct {
	Sections []Section
	Errors   []string // problems that do not belong to a single field
}

var titles = map[string]string{
	"general": "General", "ports": "Ports", "protection": "Protection", "ban": "Bans",
	"alerts": "Alerts", "docker": "Docker", "countries": "Countries",
	"process_tracking": "Processes", "dir_watch": "Directory watch",
	"connection_tracking": "Connections", "integrity": "Integrity",
	"accounts": "Accounts", "load": "High load", "rbl": "Blacklists",
	"dyndns": "Host names (dynamic IP)", "distributed": "Distributed attacks", "weblogs": "Website logs",
	"paths": "Paths", "web": "Web interface", "central": "Central panel",
}

var choices = map[string][]string{
	"general.log_level": {"debug", "info", "warn", "error"},
	"general.panel":     append([]string{"auto", "none"}, panel.Names()...),
	"ban.escalation":    {"none", "double"},
	"docker.mode":       {"auto", "on", "off"},
}

var lineLists = map[string]bool{
	"process_tracking.ignore_exe": true, "process_tracking.ignore_cmd": true,
	"dir_watch.paths": true, "dir_watch.ignore": true,
	"integrity.paths": true, "integrity.ignore": true,
	"rbl.addresses": true, "rbl.lists": true, "distributed.ignore_users": true, "weblogs.files": true,
}

// tables lists the settings that are lists of tables, edited only in the text.
var tables = map[string]string{
	"protection": "Connection limits ([[protection.conn_limit]]) and port flood limits ([[protection.port_flood]]) are edited in the text file.",
}

// readOnly sections are written by commands, not edited by hand.
var readOnly = map[string]string{
	"central": "Set by 'mdshield join'. To change it, use the text file.",
}

type schemaField struct {
	section, key string
	kind         Kind
	def          string
}

// schema lists every simple setting in the order of the Config struct, with
// its default value.
func schema() []schemaField {
	var out []schemaField
	def := reflect.ValueOf(config.Default()).Elem()
	t := def.Type()
	for i := 0; i < t.NumField(); i++ {
		sec := tag(t.Field(i))
		if t.Field(i).Type.Kind() != reflect.Struct {
			continue // [[blocklist]], [[port_knocking]]
		}
		sv := def.Field(i)
		for j := 0; j < sv.NumField(); j++ {
			f := sv.Type().Field(j)
			key := tag(f)
			name := sec + "." + key
			kind, ok := kindOf(f.Type, name)
			if !ok {
				continue
			}
			out = append(out, schemaField{sec, key, kind, show(sv.Field(j).Interface(), kind)})
		}
	}
	return out
}

func tag(f reflect.StructField) string {
	t, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
	return t
}

var durationType = reflect.TypeOf(config.Duration{})

func kindOf(t reflect.Type, name string) (Kind, bool) {
	switch {
	case t == durationType:
		return Duration, true
	case t.Kind() == reflect.Bool:
		return Bool, true
	case t.Kind() == reflect.Int:
		return Int, true
	case t.Kind() == reflect.String:
		if choices[name] != nil {
			return Choice, true
		}
		return Text, true
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.String:
		if lineLists[name] {
			return Lines, true
		}
		return Inline, true
	}
	return "", false
}

// show formats a value the way the form shows it.
func show(v any, kind Kind) string {
	switch x := v.(type) {
	case config.Duration:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case string:
		return x
	case []string:
		if kind == Lines {
			return strings.Join(x, "\n")
		}
		return strings.Join(x, ", ")
	case []any:
		s := make([]string, 0, len(x))
		for _, e := range x {
			s = append(s, fmt.Sprint(e))
		}
		return show(s, kind)
	}
	return fmt.Sprint(v)
}

// ---- reading the file ----

type entry struct {
	section, key string
	line         int // first line of the setting (0-based)
	lineStart    int // byte offset of that line
	lineEnd      int // byte offset of the end of its last line (the newline)
	start, end   int // byte offsets of the value
	note         string
	help         []string // comment lines right above
	groupStart   bool     // a blank line (or the section header) comes before it
}

type sectionInfo struct {
	name    string
	intro   []string
	lastEnd int // end offset of the last setting, or of the header line
}

type scan struct {
	entries  []entry
	sections []sectionInfo
}

func scanText(text string) scan {
	var sc scan
	lines := strings.SplitAfter(text, "\n")
	offset := 0
	section := ""
	var comments []string
	blankBefore := true
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		lineStart := offset
		offset += len(raw)
		t := strings.TrimSpace(raw)
		switch {
		case t == "":
			comments = nil
			blankBefore = true
		case strings.HasPrefix(t, "#"):
			comments = append(comments, t)
		case strings.HasPrefix(t, "[["):
			section = "" // a list of tables: its keys are not form fields
			comments = nil
		case strings.HasPrefix(t, "["):
			name := strings.TrimSpace(strings.Trim(strings.SplitN(t, "#", 2)[0], "[] \t\r"))
			section = name
			sc.sections = append(sc.sections, sectionInfo{name: name, intro: comments, lastEnd: offset})
			comments = nil
			blankBefore = true
		default:
			eq := strings.IndexByte(raw, '=')
			if eq < 0 || section == "" {
				comments = nil
				continue
			}
			key := strings.TrimSpace(raw[:eq])
			start := lineStart + eq + 1
			for start < len(text) && (text[start] == ' ' || text[start] == '\t') {
				start++
			}
			end := valueEnd(text, start)
			note := ""
			// the rest of the last line: an optional comment
			restEnd := strings.IndexByte(text[end:], '\n')
			if restEnd < 0 {
				restEnd = len(text) - end
			}
			rest := strings.TrimSpace(text[end : end+restEnd])
			if strings.HasPrefix(rest, "#") {
				note = strings.TrimSpace(strings.TrimPrefix(rest, "#"))
			}
			sc.entries = append(sc.entries, entry{section: section, key: key, line: i, lineStart: lineStart, lineEnd: end + restEnd, start: start, end: end,
				note: note, help: comments, groupStart: blankBefore})
			sc.sections[len(sc.sections)-1].lastEnd = end + restEnd
			// skip the lines a multi-line value spans
			for offset < end+restEnd && i+1 < len(lines) {
				i++
				offset += len(lines[i])
			}
			comments = nil
			blankBefore = false
		}
	}
	return sc
}

// valueEnd returns the end of the TOML value starting at i: strings and
// brackets are followed, so arrays may span lines.
func valueEnd(s string, i int) int {
	depth := 0
	last := i
	for i < len(s) {
		c := s[i]
		switch {
		case strings.HasPrefix(s[i:], `"""`) || strings.HasPrefix(s[i:], `'''`):
			q := s[i : i+3]
			j := strings.Index(s[i+3:], q)
			if j < 0 {
				return len(s)
			}
			i += 3 + j + 3
			last = i
			continue
		case c == '"':
			i++
			for i < len(s) && s[i] != '"' && s[i] != '\n' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			i++
			last = i
			continue
		case c == '\'':
			j := strings.IndexAny(s[i+1:], "'\n")
			if j < 0 {
				return len(s)
			}
			i += j + 2
			last = i
			continue
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
		case c == '\n':
			if depth <= 0 {
				return min(last, len(s))
			}
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			last = i + 1
		}
		i++
	}
	return min(last, len(s))
}

func helpOf(comments []string) []Help {
	var out []Help
	for _, c := range comments {
		t := strings.TrimPrefix(c, "#")
		if strings.Trim(t, "- ") == "" {
			if strings.TrimSpace(t) == "" && len(out) > 0 && !out[len(out)-1].Code {
				out = append(out, Help{}) // paragraph break
			}
			continue
		}
		code := strings.HasPrefix(t, "   ") || strings.HasPrefix(t, "\t")
		if code {
			t = strings.TrimPrefix(t, " ")
		} else {
			t = strings.TrimSpace(t)
		}
		if n := len(out); n > 0 && out[n-1].Code == code && out[n-1].Text != "" {
			if code {
				out[n-1].Text += "\n" + t
			} else {
				out[n-1].Text += " " + t
			}
			continue
		}
		out = append(out, Help{Code: code, Text: t})
	}
	// drop empty paragraphs at the edges
	var clean []Help
	for _, h := range out {
		if h.Text != "" {
			clean = append(clean, h)
		}
	}
	return clean
}

// Build reads the configuration text into a form.
func Build(text string) (*Form, error) {
	values, err := toml.Parse([]byte(text))
	if err != nil {
		return nil, err
	}
	sc := scanText(text)
	known := map[string]schemaField{}
	var order []string
	for _, f := range schema() {
		known[f.section+"."+f.key] = f
		order = append(order, f.section+"."+f.key)
	}
	byName := map[string]*Section{}
	var sections []*Section
	sec := func(name string) *Section {
		if s := byName[name]; s != nil {
			return s
		}
		s := &Section{Name: name, Note: tables[name]}
		byName[name] = s
		sections = append(sections, s)
		return s
	}
	for _, si := range sc.sections {
		if _, ok := titles[si.name]; ok {
			s := sec(si.name)
			if s.Intro == nil {
				s.Intro = helpOf(si.intro)
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range sc.entries {
		name := e.section + "." + e.key
		sf, ok := known[name]
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		s := sec(e.section)
		f := field(sf, values)
		f.InFile, f.Note = true, e.note
		if e.groupStart || len(e.help) > 0 || len(s.Groups) == 0 {
			s.Groups = append(s.Groups, Group{Help: helpOf(e.help)})
		}
		g := &s.Groups[len(s.Groups)-1]
		g.Fields = append(g.Fields, f)
	}
	// settings the file does not mention: shown with their default
	missing := map[string][]Field{}
	for _, name := range order {
		if seen[name] {
			continue
		}
		sf := known[name]
		if _, ok := titles[sf.section]; !ok {
			continue
		}
		missing[sf.section] = append(missing[sf.section], field(sf, values))
	}
	for _, name := range sortedKeys(missing) {
		s := sec(name)
		s.Groups = append(s.Groups, Group{Help: []Help{{Text: "Not in the file: the built-in default applies. A value set here is added to the file."}}, Fields: missing[name]})
	}
	// sections in the order of the Config struct
	rank := map[string]int{}
	for i, f := range schema() {
		if _, ok := rank[f.section]; !ok {
			rank[f.section] = i
		}
	}
	sort.SliceStable(sections, func(i, j int) bool { return rank[sections[i].Name] < rank[sections[j].Name] })
	form := &Form{}
	for _, s := range sections {
		if ro := readOnly[s.Name]; ro != "" {
			s.Note = ro
			for gi := range s.Groups {
				for fi := range s.Groups[gi].Fields {
					s.Groups[gi].Fields[fi].ReadOnly = true
				}
			}
		}
		form.Sections = append(form.Sections, *s)
	}
	return form, nil
}

func sortedKeys(m map[string][]Field) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func field(sf schemaField, values map[string]any) Field {
	f := Field{Section: sf.section, Key: sf.key, Kind: sf.kind, Default: sf.def, Value: sf.def,
		Options: choices[sf.section+"."+sf.key]}
	if tbl, ok := values[sf.section].(map[string]any); ok {
		if v, ok := tbl[sf.key]; ok {
			f.Value = show(v, sf.kind)
		}
	}
	f.Orig = f.Value
	if f.Kind == Choice && !contains(f.Options, f.Value) {
		f.Options = append([]string{f.Value}, f.Options...)
	}
	return f
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- writing changes ----

// Normalize turns what was typed into a field into the form's own format,
// so an unchanged value compares equal however it was typed.
func Normalize(kind Kind, v string) (string, error) {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	switch kind {
	case Bool:
		if v == "true" {
			return "true", nil
		}
		return "false", nil
	case Int:
		v = strings.TrimSpace(v)
		if _, err := strconv.Atoi(v); err != nil {
			return v, fmt.Errorf("must be a whole number")
		}
		return v, nil
	case Inline:
		return strings.Join(split(v, ",\n"), ", "), nil
	case Lines:
		return strings.Join(split(v, "\n"), "\n"), nil
	case Duration:
		v = strings.TrimSpace(v)
		if _, err := config.ParseDuration(v); err != nil {
			return v, fmt.Errorf("must be a duration such as 30s, 10m, 4h or 7d")
		}
		return v, nil
	}
	return strings.TrimSpace(v), nil
}

func split(v, seps string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Literal writes a form value as TOML.
func Literal(kind Kind, v string, indent string) string {
	switch kind {
	case Bool, Int:
		return v
	case Inline, Lines:
		var items []string
		if kind == Inline {
			items = split(v, ",\n")
		} else {
			items = split(v, "\n")
		}
		q := make([]string, len(items))
		for i, it := range items {
			q[i] = quote(it)
		}
		one := "[" + strings.Join(q, ", ") + "]"
		if len(one) <= 72 || len(items) < 2 {
			return one
		}
		return "[\n" + indent + "    " + strings.Join(q, ",\n"+indent+"    ") + ",\n" + indent + "]"
	}
	return quote(v)
}

func quote(s string) string {
	if strings.ContainsRune(s, '\\') && !strings.ContainsAny(s, "'\n") {
		return "'" + s + "'"
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// FieldError is a value that could not be read, for one field.
type FieldError struct {
	Name string
	Msg  string
}

func (e FieldError) Error() string { return e.Name + " " + e.Msg }

// Apply writes the submitted values (keyed by full name, e.g.
// "ports.tcp_in") into the text. Only values that differ from the file are
// changed; settings missing from the file are added when they differ from
// the default. It returns the new text and the names of changed settings.
func Apply(text string, submitted map[string]string) (string, []string, []FieldError) {
	values, err := toml.Parse([]byte(text))
	if err != nil {
		return text, nil, []FieldError{{Name: "file", Msg: err.Error()}}
	}
	sc := scanText(text)
	pos := map[string]entry{}
	for _, e := range sc.entries {
		name := e.section + "." + e.key
		if _, ok := pos[name]; !ok {
			pos[name] = e
		}
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	var changed []string
	var errs []FieldError
	added := map[string][]string{}
	var addOrder []string
	for _, sf := range schema() {
		name := sf.section + "." + sf.key
		raw, ok := submitted[name]
		if !ok || readOnly[sf.section] != "" {
			continue
		}
		v, err := Normalize(sf.kind, raw)
		if err != nil {
			errs = append(errs, FieldError{name, err.Error()})
			continue
		}
		cur := field(sf, values).Value
		if v == cur {
			continue
		}
		changed = append(changed, name)
		if e, ok := pos[name]; ok {
			edits = append(edits, edit{e.start, e.end, Literal(sf.kind, v, "")})
			continue
		}
		if _, ok := added[sf.section]; !ok {
			addOrder = append(addOrder, sf.section)
		}
		added[sf.section] = append(added[sf.section], sf.key+" = "+Literal(sf.kind, v, ""))
	}
	if len(errs) > 0 {
		return text, nil, errs
	}
	ends := map[string]int{}
	for _, s := range sc.sections {
		if _, ok := ends[s.name]; !ok {
			ends[s.name] = s.lastEnd
		}
	}
	var tail []string
	for _, s := range addOrder {
		lines := strings.Join(added[s], "\n")
		if at, ok := ends[s]; ok {
			ins := lines + "\n" // right after the section header line
			if at > 0 && at <= len(text) && text[at-1] != '\n' {
				ins = "\n" + lines // at the end of the last setting's line
			}
			edits = append(edits, edit{at, at, ins})
		} else {
			tail = append(tail, "\n["+s+"]\n"+lines+"\n")
		}
	}
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := text
	for _, e := range edits {
		out = out[:e.start] + e.text + out[e.end:]
	}
	if len(tail) > 0 {
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += strings.Join(tail, "")
	}
	return out, changed, nil
}

// AttachErrors puts validation problems ("ports.tcp_in: ...") next to their
// fields; the rest stay in Form.Errors.
func (f *Form) AttachErrors(problems []string) {
	idx := map[string]*Field{}
	for si := range f.Sections {
		for gi := range f.Sections[si].Groups {
			for fi := range f.Sections[si].Groups[gi].Fields {
				fl := &f.Sections[si].Groups[gi].Fields[fi]
				idx[fl.Name()] = fl
			}
		}
	}
	for _, p := range problems {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		best := ""
		for name := range idx {
			if strings.HasPrefix(p, name) && len(name) > len(best) {
				rest := p[len(name):]
				if rest == "" || strings.ContainsAny(rest[:1], " :[") {
					best = name
				}
			}
		}
		if best == "" {
			f.Errors = append(f.Errors, p)
			continue
		}
		fl := idx[best]
		msg := strings.TrimLeft(p[len(best):], ": ")
		if fl.Error != "" {
			fl.Error += "; "
		}
		fl.Error += msg
	}
}

// SetValues shows submitted values in the form (after a failed check, so
// nothing typed is lost).
func (f *Form) SetValues(submitted map[string]string) {
	for si := range f.Sections {
		for gi := range f.Sections[si].Groups {
			for fi := range f.Sections[si].Groups[gi].Fields {
				fl := &f.Sections[si].Groups[gi].Fields[fi]
				if v, ok := submitted[fl.Name()]; ok && !fl.ReadOnly {
					if n, err := Normalize(fl.Kind, v); err == nil {
						fl.Value = n
					} else {
						fl.Value = v
					}
				}
			}
		}
	}
}

// ErrorCount counts the fields with a problem.
func (f *Form) ErrorCount() int {
	n := 0
	for _, s := range f.Sections {
		n += s.ErrorCount()
	}
	return n
}

// ErrorCount counts the fields of the section with a problem.
func (s Section) ErrorCount() int {
	n := 0
	for _, g := range s.Groups {
		for _, f := range g.Fields {
			if f.Error != "" {
				n++
			}
		}
	}
	return n
}
