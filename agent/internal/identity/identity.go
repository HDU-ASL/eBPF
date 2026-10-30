package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

func ID(prefix string, parts ...interface{}) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%v\x00", p)
	}
	return prefix + "-" + hex.EncodeToString(h.Sum(nil))[:32]
}
func Process(host, boot string, tgid uint32, start uint64) string {
	return ID("proc", host, boot, tgid, start)
}
func File(host, boot, epoch string, mount uint64, major, minor uint32, inode uint64) string {
	return ID("file", host, boot, epoch, mount, major, minor, inode)
}
func Connection(host, boot string, namespace, key, generation uint64) string {
	return ID("connection", host, boot, namespace, key, generation)
}

type Image struct {
	Sequence uint32
	KernelID uint32
	Known    bool
}
type Images struct{ Values map[string]Image }

func NewImages() *Images { return &Images{Values: map[string]Image{}} }
func (i *Images) Invalidate(uid string) {
	if v, ok := i.Values[uid]; ok {
		v.Known = false
		i.Values[uid] = v
	}
}
func (i *Images) Retire(uid string) { delete(i.Values, uid) }
func (i *Images) ObserveExec(uid string, kernel uint32) uint32 {
	if _, ok := i.Values[uid]; !ok && len(i.Values) >= 8192 {
		return 0
	}
	v := i.Values[uid]
	v.Sequence++
	v.KernelID = kernel
	v.Known = true
	i.Values[uid] = v
	return v.Sequence
}
func (i *Images) Resolve(uid string, kernel uint32) *uint32 {
	v, ok := i.Values[uid]
	if !ok || !v.Known || v.KernelID != kernel {
		if ok {
			v.Known = false
			i.Values[uid] = v
		}
		return nil
	}
	seq := v.Sequence
	return &seq
}

// Lookup does not invalidate the current image when the record describes the
// historical initiator of a socket rather than the currently executing task.
func (i *Images) Lookup(uid string, kernel uint32) *uint32 {
	v, ok := i.Values[uid]
	if !ok || !v.Known || v.KernelID != kernel {
		return nil
	}
	seq := v.Sequence
	return &seq
}
