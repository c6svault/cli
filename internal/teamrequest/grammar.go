package teamrequest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

func domain(name string) []byte { return []byte("c6s.team-request." + name + ".v1\x00") }
func prefix(name string) []byte { return append(domain(name), 1, 1) }
func digest(data []byte) []byte { h := sha256.Sum256(data); return h[:] }
func nonzero(data []byte) bool {
	var v byte
	for _, b := range data {
		v |= b
	}
	return len(data) == 32 && v != 0
}
func positive(n uint64) bool { return n > 0 && n <= math.MaxInt64 }
func validText(s string, max int, empty bool) bool {
	return (empty || len(s) > 0) && len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
func validPoint(b []byte) bool {
	if len(b) != 65 || b[0] != 4 {
		return false
	}
	_, err := ecdh.P256().NewPublicKey(b)
	return err == nil
}

var originPattern = regexp.MustCompile(`^https://([^/:?#]+)(?::([1-9][0-9]{0,4}))?(/?)$`)
var labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var numericHost = regexp.MustCompile(`^[0-9.]+$`)
var decimalOctet = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})$`)
var hexLabel = regexp.MustCompile(`^0x[0-9a-f]*$`)

// RFC0016-only bounded ASCII origin profile. All ACE/punycode labels are
// unsupported; do not normalize or substitute a URL/IDNA implementation here.
func validOrigin(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	m := originPattern.FindStringSubmatch(s)
	if m == nil || len(m[1]) > 253 {
		return false
	}
	labels := strings.Split(m[1], ".")
	for _, l := range labels {
		if len(l) > 63 || !labelPattern.MatchString(l) || strings.HasPrefix(l, "xn--") {
			return false
		}
	}
	if numericHost.MatchString(m[1]) {
		if len(labels) != 4 {
			return false
		}
		for _, l := range labels {
			n, e := strconv.Atoi(l)
			if e != nil || !decimalOctet.MatchString(l) || n > 255 {
				return false
			}
		}
	} else {
		last := labels[len(labels)-1]
		if !strings.ContainsAny(last, "abcdefghijklmnopqrstuvwxyz") || hexLabel.MatchString(last) {
			return false
		}
	}
	if m[2] != "" {
		n, e := strconv.Atoi(m[2])
		if e != nil || n > 65535 {
			return false
		}
	}
	return true
}

var environmentPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func absolutePath(p string) bool {
	if !validText(p, 4096, false) {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return !strings.HasPrefix(p, "//")
	}
	if len(p) < 3 || !((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':' || (p[2] != '/' && p[2] != '\\') {
		return false
	}
	for _, r := range p[3:] {
		if r < 32 || strings.ContainsRune(`:"<>|?*`, r) {
			return false
		}
	}
	return true
}

type writer struct {
	data   []byte
	max    int
	failed bool
}

func newWriter(max int) *writer { return &writer{max: max} }
func (w *writer) raw(b []byte) {
	if w.failed || len(b) > w.max-len(w.data) {
		w.failed = true
		return
	}
	w.data = append(w.data, b...)
}
func (w *writer) result() ([]byte, error) {
	if w.failed {
		return nil, ErrInvalid
	}
	return w.data, nil
}
func (w *writer) count(n, max, min int) bool {
	if w.failed || n < min || n > max {
		w.failed = true
		return false
	}
	w.raw(binary.BigEndian.AppendUint16(nil, uint16(n)))
	return !w.failed
}
func (w *writer) text(s string, max int, empty, wide bool) {
	if !validText(s, max, empty) {
		w.failed = true
		return
	}
	if wide {
		w.raw(binary.BigEndian.AppendUint32(nil, uint32(len(s))))
	} else {
		w.raw(binary.BigEndian.AppendUint16(nil, uint16(len(s))))
	}
	w.raw([]byte(s))
}
func (w *writer) id(s string) { w.text(s, 128, false, false) }
func (w *writer) origin(s string) {
	if !validOrigin(s) {
		w.failed = true
		return
	}
	w.text(s, 256, false, false)
}
func (w *writer) uint(n uint64) {
	if !positive(n) {
		w.failed = true
		return
	}
	w.raw(binary.BigEndian.AppendUint64(nil, n))
}
func (w *writer) zero(n uint64) {
	if n > math.MaxInt64 {
		w.failed = true
		return
	}
	w.raw(binary.BigEndian.AppendUint64(nil, n))
}
func (w *writer) fixed(b []byte, n int) {
	if len(b) != n {
		w.failed = true
		return
	}
	w.raw(b)
}
func (w *writer) digest(b []byte) {
	if !nonzero(b) {
		w.failed = true
		return
	}
	w.raw(b)
}
func (w *writer) hex32(b []byte) { w.fixed(b, 32) }
func (w *writer) nonce(b []byte) { w.fixed(b, 12) }
func (w *writer) ct48(b []byte)  { w.fixed(b, 48) }
func (w *writer) point(b []byte) {
	if !validPoint(b) {
		w.failed = true
		return
	}
	w.raw(b)
}
func (w *writer) enum(n byte, max byte) {
	if n < 1 || n > max {
		w.failed = true
		return
	}
	w.raw([]byte{n})
}
func (w *writer) role(n byte)          { w.enum(n, 3) }
func (w *writer) kind(n byte)          { w.enum(n, 2) }
func (w *writer) use(n byte)           { w.enum(n, 3) }
func (w *writer) authorKind(n byte)    { w.enum(n, 2) }
func (w *writer) environment(s string) { w.text(s, 128, false, true) }
func (w *writer) summary(s string)     { w.text(s, 4096, false, true) }
func (w *writer) path(s string)        { w.text(s, 4096, false, true) }
func (w *writer) cwd(s string)         { w.text(s, 4096, true, true) }
func (w *writer) argument(s string)    { w.text(s, 4096, true, true) }
func (w *writer) blob(b []byte, max int) {
	if len(b) == 0 || len(b) > max {
		w.failed = true
		return
	}
	w.raw(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
	w.raw(b)
}
func (w *writer) projectionBytes(b []byte)   { w.blob(b, MaxProjectionBytes) }
func (w *writer) ciphertext(b []byte)        { w.blob(b, MaxIntentBytes+16) }
func (w *writer) envelopeBytes(b []byte)     { w.blob(b, MaxEnvelopeBytes) }
func (w *writer) distributionBytes(b []byte) { w.blob(b, MaxDistributionBytes) }

type reader struct {
	data   []byte
	offset int
	failed bool
}

func newReader(b []byte, max int) *reader {
	return &reader{data: b, failed: len(b) == 0 || len(b) > max}
}
func (r *reader) take(n int) []byte {
	if r.failed || n < 0 || n > len(r.data)-r.offset {
		r.failed = true
		return nil
	}
	b := bytes.Clone(r.data[r.offset : r.offset+n])
	r.offset += n
	return b
}
func (r *reader) prefix(p []byte) {
	if !bytes.Equal(r.take(len(p)), p) {
		r.failed = true
	}
}
func (r *reader) u8() byte {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}
func (r *reader) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}
func (r *reader) u32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
func (r *reader) uint() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}
func (r *reader) zero() uint64 { return r.uint() }
func (r *reader) count(max, min int) int {
	n := r.u16()
	if r.failed || n < min || n > max {
		r.failed = true
		return 0
	}
	return n
}
func (r *reader) text(max int, empty, wide bool) string {
	var n uint32
	if wide {
		n = r.u32()
	} else {
		n = uint32(r.u16())
	}
	if n > uint32(max) || (!empty && n == 0) {
		r.failed = true
		return ""
	}
	return string(r.take(int(n)))
}
func (r *reader) id() string          { return r.text(128, false, false) }
func (r *reader) origin() string      { return r.text(256, false, false) }
func (r *reader) digest() []byte      { return r.take(32) }
func (r *reader) hex32() []byte       { return r.take(32) }
func (r *reader) nonce() []byte       { return r.take(12) }
func (r *reader) ct48() []byte        { return r.take(48) }
func (r *reader) point() []byte       { return r.take(65) }
func (r *reader) role() byte          { return r.u8() }
func (r *reader) kind() byte          { return r.u8() }
func (r *reader) use() byte           { return r.u8() }
func (r *reader) authorKind() byte    { return r.u8() }
func (r *reader) environment() string { return r.text(128, false, true) }
func (r *reader) summary() string     { return r.text(4096, false, true) }
func (r *reader) path() string        { return r.text(4096, false, true) }
func (r *reader) cwd() string         { return r.text(4096, true, true) }
func (r *reader) argument() string    { return r.text(4096, true, true) }
func (r *reader) blob(max int) []byte {
	n := r.u32()
	if n == 0 || n > uint32(max) {
		r.failed = true
		return nil
	}
	return r.take(int(n))
}
func (r *reader) projectionBytes() []byte   { return r.blob(MaxProjectionBytes) }
func (r *reader) ciphertext() []byte        { return r.blob(MaxIntentBytes + 16) }
func (r *reader) envelopeBytes() []byte     { return r.blob(MaxEnvelopeBytes) }
func (r *reader) distributionBytes() []byte { return r.blob(MaxDistributionBytes) }
