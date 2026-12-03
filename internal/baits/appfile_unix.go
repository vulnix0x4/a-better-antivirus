//go:build !windows

package baits

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ReadAppFile reads at most max bytes of file p, an app's file in the
// person u's folders (Discord's startup file, see package clientfix): an
// ordinary file (never through a link at its own name), with u's own
// rights, never root's (see asPerson).
func ReadAppFile(u config.UserInfo, p string, max int64) ([]byte, error) {
	var b []byte
	var size int64
	var err error
	if e := asPerson(u, p, func() { b, size, err = newFS(u).readOwn(p, max) }); e != nil {
		return nil, e
	}
	if err == nil && b == nil && size > max {
		return nil, ErrTooBig
	}
	return b, err
}

// RewriteAppFile replaces what file p holds with data, with u's own rights:
// a link there leads nowhere they couldn't write anyway.
func RewriteAppFile(u config.UserInfo, p string, data []byte) error {
	var err error
	if e := asPerson(u, p, func() {
		var fi os.FileInfo
		if fi, err = os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
			err = &os.PathError{Op: "write", Path: p, Err: ErrRedirect}
			return
		}
		if err == nil {
			err = newFS(u).rewrite(p, data)
		}
		if err != nil && fi != nil && fi.Mode().Perm()&0o200 == 0 {
			// Made read-only (as Raid does on Windows): theirs, so they
			// may make it writable again.
			if os.Chmod(p, fi.Mode().Perm()|0o200) == nil {
				err = newFS(u).rewrite(p, data)
			}
		}
	}); e != nil {
		return e
	}
	return err
}

// AppFileChanged is when file p was last written.
func AppFileChanged(u config.UserInfo, p string) (time.Time, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}

// HashAppFile is the SHA-256 of all of file p (an ordinary file, never
// through a link at its own name, read with u's own rights), read a piece at
// a time: for a file too big to read whole.
func HashAppFile(u config.UserInfo, p string) (string, error) {
	var sum string
	var err error
	if e := asPerson(u, p, func() {
		var fi os.FileInfo
		if fi, err = os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
			err = &os.PathError{Op: "read", Path: p, Err: ErrRedirect}
			return
		}
		if err != nil {
			return
		}
		var f *os.File
		if f, err = paths.OpenRegular(p); err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		var n int64
		if n, err = io.Copy(h, io.LimitReader(f, maxHash+1)); err == nil && n > maxHash {
			err = errors.New("bigger than ABA hashes")
		}
		if err == nil {
			sum = hex.EncodeToString(h.Sum(nil))
		}
	}); e != nil {
		return "", e
	}
	return sum, err
}
