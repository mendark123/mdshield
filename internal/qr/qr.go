// Package qr is a small QR Code generator (ISO/IEC 18004, byte mode),
// written for showing 2FA setup links in a terminal without dependencies.
// The structure follows Project Nayuki's reference implementation.
package qr

import (
	"errors"
	"image"
	"image/color"
	"strings"
)

// Level is the error correction level.
type Level int

const (
	L Level = iota // ~7% recovery
	M              // ~15%
	Q              // ~25%
	H              // ~30%
)

var formatBits = [4]int{1, 0, 3, 2}

var eccPerBlock = [4][41]int{
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
	{-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
}

var numBlocks = [4][41]int{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
	{-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
	{-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
}

// Code is an encoded QR symbol. Modules[y][x] is true for dark.
type Code struct {
	Version int
	Size    int
	Modules [][]bool
	fn      [][]bool
}

func rawDataModules(ver int) int {
	r := (16*ver+128)*ver + 64
	if ver >= 2 {
		na := ver/7 + 2
		r -= (25*na-10)*na - 55
		if ver >= 7 {
			r -= 36
		}
	}
	return r
}

func dataCodewords(ver int, lvl Level) int {
	return rawDataModules(ver)/8 - eccPerBlock[lvl][ver]*numBlocks[lvl][ver]
}

// Encode encodes data in byte mode with the smallest version that fits.
func Encode(data []byte, lvl Level) (*Code, error) {
	ver := 0
	for v := 1; v <= 40; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		if 4+ccBits+8*len(data) <= dataCodewords(v, lvl)*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errors.New("qr: data too long")
	}
	ccBits := 8
	if ver >= 10 {
		ccBits = 16
	}
	var bb bitBuffer
	bb.append(0x4, 4)
	bb.append(len(data), ccBits)
	for _, b := range data {
		bb.append(int(b), 8)
	}
	capBits := dataCodewords(ver, lvl) * 8
	bb.append(0, min(4, capBits-len(bb)))
	bb.append(0, (8-len(bb)%8)%8)
	for pad := 0xEC; len(bb) < capBits; pad ^= 0xEC ^ 0x11 {
		bb.append(pad, 8)
	}
	cw := make([]byte, len(bb)/8)
	for i, bit := range bb {
		if bit {
			cw[i>>3] |= 1 << (7 - uint(i&7))
		}
	}
	c := &Code{Version: ver, Size: ver*4 + 17}
	c.Modules = grid(c.Size)
	c.fn = grid(c.Size)
	c.drawFunctionPatterns(lvl)
	c.drawCodewords(addECC(cw, ver, lvl))
	best, bestPenalty := 0, -1
	for m := 0; m < 8; m++ {
		c.applyMask(m)
		c.drawFormat(lvl, m)
		if p := c.penalty(); bestPenalty < 0 || p < bestPenalty {
			best, bestPenalty = m, p
		}
		c.applyMask(m) // undo (XOR)
	}
	c.applyMask(best)
	c.drawFormat(lvl, best)
	return c, nil
}

type bitBuffer []bool

func (b *bitBuffer) append(val, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, (val>>uint(i))&1 != 0)
	}
}

func grid(n int) [][]bool {
	g := make([][]bool, n)
	for i := range g {
		g[i] = make([]bool, n)
	}
	return g
}

func (c *Code) set(x, y int, dark bool) {
	c.Modules[y][x] = dark
	c.fn[y][x] = true
}

func (c *Code) drawFunctionPatterns(lvl Level) {
	for i := 0; i < c.Size; i++ {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	c.drawFinder(3, 3)
	c.drawFinder(c.Size-4, 3)
	c.drawFinder(3, c.Size-4)
	pos := c.alignmentPositions()
	n := len(pos)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			c.drawAlignment(pos[i], pos[j])
		}
	}
	c.drawFormat(lvl, 0)
	c.drawVersion()
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (c *Code) drawFinder(x, y int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			d := max(abs(dx), abs(dy))
			xx, yy := x+dx, y+dy
			if xx >= 0 && xx < c.Size && yy >= 0 && yy < c.Size {
				c.set(xx, yy, d != 2 && d != 4)
			}
		}
	}
}

func (c *Code) drawAlignment(x, y int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
		}
	}
}

func (c *Code) alignmentPositions() []int {
	if c.Version == 1 {
		return nil
	}
	na := c.Version/7 + 2
	step := (c.Version*8 + na*3 + 5) / (na*4 - 4) * 2
	res := make([]int, na)
	res[0] = 6
	for i, p := na-1, c.Size-7; i >= 1; i, p = i-1, p-step {
		res[i] = p
	}
	return res
}

func (c *Code) drawFormat(lvl Level, mask int) {
	data := formatBits[lvl]<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>uint(i))&1 != 0 }
	for i := 0; i <= 5; i++ {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

func (c *Code) drawVersion() {
	if c.Version < 7 {
		return
	}
	rem := c.Version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := c.Version<<12 | rem
	for i := 0; i < 18; i++ {
		b := (bits>>uint(i))&1 != 0
		a, bb := c.Size-11+i%3, i/3
		c.set(a, bb, b)
		c.set(bb, a, b)
	}
}

func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range res {
			res[j] = gfMul(res[j], root)
			if j+1 < len(res) {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i, coef := range div {
			res[i] ^= gfMul(coef, f)
		}
	}
	return res
}

func addECC(data []byte, ver int, lvl Level) []byte {
	nb := numBlocks[lvl][ver]
	eccLen := eccPerBlock[lvl][ver]
	raw := rawDataModules(ver) / 8
	numShort := nb - raw%nb
	shortLen := raw / nb
	div := rsDivisor(eccLen)
	var blocks [][]byte
	k := 0
	for i := 0; i < nb; i++ {
		datLen := shortLen - eccLen
		if i >= numShort {
			datLen++
		}
		dat := append([]byte(nil), data[k:k+datLen]...)
		k += datLen
		ecc := rsRemainder(dat, div)
		if i < numShort {
			dat = append(dat, 0)
		}
		blocks = append(blocks, append(dat, ecc...))
	}
	var out []byte
	for i := range blocks[0] {
		for j, b := range blocks {
			if i != shortLen-eccLen || j >= numShort {
				out = append(out, b[i])
			}
		}
	}
	return out
}

func (c *Code) drawCodewords(data []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < c.Size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = c.Size - 1 - vert
				}
				if !c.fn[y][x] && i < len(data)*8 {
					c.Modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 != 0
					i++
				}
			}
		}
	}
}

func (c *Code) applyMask(m int) {
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.fn[y][x] {
				continue
			}
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv {
				c.Modules[y][x] = !c.Modules[y][x]
			}
		}
	}
}

// penalty scores a masked symbol (rules N1, N2 and N4 of the standard;
// N3 is omitted, which only affects which valid mask gets picked).
func (c *Code) penalty() int {
	p := 0
	n := c.Size
	run := func(get func(i, j int) bool) {
		for i := 0; i < n; i++ {
			cnt := 1
			for j := 1; j < n; j++ {
				if get(i, j) == get(i, j-1) {
					cnt++
					if cnt == 5 {
						p += 3
					} else if cnt > 5 {
						p++
					}
				} else {
					cnt = 1
				}
			}
		}
	}
	run(func(i, j int) bool { return c.Modules[i][j] })
	run(func(i, j int) bool { return c.Modules[j][i] })
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if c.Modules[y][x] {
				dark++
			}
			if x < n-1 && y < n-1 {
				v := c.Modules[y][x]
				if v == c.Modules[y][x+1] && v == c.Modules[y+1][x] && v == c.Modules[y+1][x+1] {
					p += 3
				}
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10) + total - 1) / total
	return p + (k-1)*10
}

// Terminal renders the code with Unicode half blocks and explicit ANSI
// colors (black on white), two module rows per text line, with a quiet zone.
func (c *Code) Terminal() string {
	const quiet = 2
	n := c.Size + 2*quiet
	at := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Modules[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			top, bottom := at(x, y), at(x, y+1)
			fg, bg := "97", "107" // white
			if top {
				fg = "30"
			}
			if bottom {
				bg = "40"
			}
			b.WriteString("\x1b[" + fg + ";" + bg + "m▀")
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}

// Image renders the code as a black-and-white image.
func (c *Code) Image(scale, border int) image.Image {
	n := (c.Size + 2*border) * scale
	img := image.NewGray(image.Rect(0, 0, n, n))
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			mx, my := x/scale-border, y/scale-border
			v := uint8(255)
			if mx >= 0 && my >= 0 && mx < c.Size && my < c.Size && c.Modules[my][mx] {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	return img
}
