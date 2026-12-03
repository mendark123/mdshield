package history

import "strings"

// Line is one line of a diff: Kind is ' ' (same), '-' (only in the old
// text) or '+' (only in the new text). Gap marks skipped unchanged lines.
type Line struct {
	Kind    byte   `json:"kind"`
	Text    string `json:"text"`
	OldLine int    `json:"old,omitempty"`
	NewLine int    `json:"new,omitempty"`
	Gap     bool   `json:"gap,omitempty"`
}

// maxCells bounds the comparison table (old lines x new lines).
const maxCells = 4_000_000

// Diff compares two texts line by line and keeps `context` unchanged lines
// around each change. Identical texts give no lines.
func Diff(oldText, newText string, context int) []Line {
	a, b := splitLines(oldText), splitLines(newText)
	ops := compare(a, b)
	changed := false
	for _, op := range ops {
		if op.Kind != ' ' {
			changed = true
			break
		}
	}
	if !changed {
		return nil
	}
	keep := make([]bool, len(ops))
	for i, op := range ops {
		if op.Kind == ' ' {
			continue
		}
		for j := max(0, i-context); j <= min(len(ops)-1, i+context); j++ {
			keep[j] = true
		}
	}
	var out []Line
	gap := false
	for i, op := range ops {
		if !keep[i] {
			gap = true
			continue
		}
		if gap && len(out) > 0 {
			out = append(out, Line{Gap: true})
		}
		gap = false
		out = append(out, op)
	}
	if gap && len(out) > 0 {
		out = append(out, Line{Gap: true})
	}
	return out
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// compare is a longest-common-subsequence diff. Common leading and trailing
// lines are trimmed first, which keeps the table small for typical edits.
func compare(a, b []string) []Line {
	var head []Line
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		head = append(head, Line{Kind: ' ', Text: a[i], OldLine: i + 1, NewLine: i + 1})
		i++
	}
	ea, eb := len(a), len(b)
	var tail []Line
	for ea > i && eb > i && a[ea-1] == b[eb-1] {
		ea--
		eb--
		tail = append([]Line{{Kind: ' ', Text: a[ea], OldLine: ea + 1, NewLine: eb + 1}}, tail...)
	}
	ma, mb := a[i:ea], b[i:eb]
	var mid []Line
	if len(ma)*len(mb) > maxCells { // too big to align: show as replaced
		for k, l := range ma {
			mid = append(mid, Line{Kind: '-', Text: l, OldLine: i + k + 1})
		}
		for k, l := range mb {
			mid = append(mid, Line{Kind: '+', Text: l, NewLine: i + k + 1})
		}
	} else {
		n, m := len(ma), len(mb)
		lcs := make([][]int32, n+1)
		for x := range lcs {
			lcs[x] = make([]int32, m+1)
		}
		for x := n - 1; x >= 0; x-- {
			for y := m - 1; y >= 0; y-- {
				if ma[x] == mb[y] {
					lcs[x][y] = lcs[x+1][y+1] + 1
				} else if lcs[x+1][y] >= lcs[x][y+1] {
					lcs[x][y] = lcs[x+1][y]
				} else {
					lcs[x][y] = lcs[x][y+1]
				}
			}
		}
		x, y := 0, 0
		for x < n || y < m {
			switch {
			case x < n && y < m && ma[x] == mb[y]:
				mid = append(mid, Line{Kind: ' ', Text: ma[x], OldLine: i + x + 1, NewLine: i + y + 1})
				x++
				y++
			case x < n && (y == m || lcs[x+1][y] >= lcs[x][y+1]): // removals first
				mid = append(mid, Line{Kind: '-', Text: ma[x], OldLine: i + x + 1})
				x++
			default:
				mid = append(mid, Line{Kind: '+', Text: mb[y], NewLine: i + y + 1})
				y++
			}
		}
	}
	return append(append(head, mid...), tail...)
}
