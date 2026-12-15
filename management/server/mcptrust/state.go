// state.go|management/server/mcptrust/state.go|rev 3.0.0
package mcptrust

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// The floor contains the exact last signed snapshot, or the pinned profile
// hash installed once by an offline custodian. Never initialize a lost floor.
func (v *Verifier) decode(raw []byte) (snapshot, bool) {
	var s snapshot
	if !check(raw, "state", v.p.Key, &s) || s.V != 1 || s.Profile != v.c.ProfileSHA256 || s.Epoch != v.c.Epoch || s.Stream != v.p.Stream || s.Seq < 1 || s.Iat < v.p.Iat || s.Exp > v.p.Exp || !validTime(s.Iat, s.Exp, s.Iat, 15) || !sorted(s.Active, digest) || !sorted(s.Revoked, digest) {
		return s, false
	}
	for _, h := range s.Active {
		if _, ok := slices.BinarySearch(s.Revoked, h); ok {
			return s, false
		}
	}
	return s, true
}
func (v *Verifier) current() (snapshot, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var empty snapshot
	done, err := lock(v.c.LedgerDir)
	if err != nil {
		return empty, errDenied
	}
	defer done()
	if !v.enabled() {
		return empty, errDenied
	}
	raw, err := v.readState()
	if err != nil {
		return empty, errDenied
	}
	return v.advance(raw)
}
func (v *Verifier) advance(raw []byte) (snapshot, error) {
	var empty snapshot
	s, ok := v.decode(raw)
	if !ok || !validTime(s.Iat, s.Exp, v.now().Unix(), 15) {
		return empty, errDenied
	}
	prev, err := read(filepath.Join(v.c.LedgerDir, "floor"), 65536)
	if err != nil {
		return empty, errDenied
	}
	if !bytes.Equal(prev, raw) {
		if string(prev) != v.c.ProfileSHA256 {
			old, ok := v.decode(prev)
			if !ok || s.Seq <= old.Seq || s.Iat < old.Iat || !subset(old.Revoked, s.Revoked) {
				return empty, errDenied
			}
		}
		if replace(v.c.LedgerDir, "floor", raw) != nil {
			return empty, errDenied
		}
	}
	if !validTime(s.Iat, s.Exp, v.now().Unix(), 15) {
		return empty, errDenied
	}
	return s, nil
}
func (v *Verifier) enabled() bool {
	_, e := os.Lstat(filepath.Join(v.c.LedgerDir, "suspended"))
	return os.IsNotExist(e)
}
func (v *Verifier) Status() (Status, error) {
	st := Status{Mode: v.c.Mode, Tools: slices.Clone(v.c.Tools), Epoch: v.c.Epoch, ProfileExpiry: v.p.Exp, ProfileSHA256: v.c.ProfileSHA256, Tenant: v.c.Tenant, ClientID: v.c.Client, AccountID: v.c.AccountID}
	s, err := v.current()
	st.Suspended = !v.enabled()
	if st.Suspended {
		return st, nil
	}
	st.Sequence, st.IssuedAt, st.ExpiresAt = s.Seq, s.Iat, s.Exp
	return st, err
}

// Suspend is terminal until an offline administrator recommissions this arm.
func (v *Verifier) Suspend() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	done, err := lock(v.c.LedgerDir)
	if err != nil {
		return errDenied
	}
	defer done()
	return replace(v.c.LedgerDir, "suspended", []byte(v.c.ProfileSHA256))
}
func absolute(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
func read(path string, sizeLimit int64) ([]byte, error) {
	if !absolute(path) || !parents(filepath.Dir(path)) {
		return nil, errDenied
	}
	f, e := secureOpen(path)
	if e != nil {
		return nil, errDenied
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || !owned(st) || st.Mode().Perm()&0037 != 0 || st.Size() > sizeLimit {
		return nil, errDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, sizeLimit+1))
	if e != nil || int64(len(b)) != st.Size() {
		return nil, errDenied
	}
	return b, nil
}
func parents(p string) bool {
	for {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || !owned(st) || st.Mode().Perm()&0022 != 0 {
			return false
		}
		if filepath.Dir(p) == p {
			return true
		}
		p = filepath.Dir(p)
	}
}
func (v *Verifier) readState() ([]byte, error) {
	if v.c.StateWriterUID == 0 {
		return read(v.c.StateFile, 65536)
	}
	return sharedState(v.c.StateFile, v.c.StateWriterUID)
}

func replace(dir, name string, b []byte) error {
	return replaceMode(dir, name, b, 0600)
}

func replaceMode(dir, name string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(dir, ".new-")
	if e != nil {
		return errDenied
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e != nil || c != nil {
		return errDenied
	}
	if os.Rename(f.Name(), filepath.Join(dir, name)) != nil {
		return errDenied
	}
	d, e := os.Open(dir)
	if e != nil {
		return errDenied
	}
	defer d.Close()
	if d.Sync() != nil {
		return errDenied
	}
	return nil
}
