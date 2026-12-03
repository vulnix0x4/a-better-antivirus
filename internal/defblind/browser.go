package defblind

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// IsProgram reports whether the file at path is a Windows program or DLL
// (a PE file: "MZ", whatever its name says).
func IsProgram(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 2)
	if _, err := io.ReadFull(f, b); err != nil {
		return false
	}
	return b[0] == 'M' && b[1] == 'Z'
}

// Vouched reports whether sig is one the browser's install folder holds:
// valid, by the browser's maker, by Microsoft (Chrome ships Microsoft's
// own d3dcompiler_47.dll, Edge is Microsoft's) or by another maker whose
// program the browser ships (Also: Edge ships Google's Widevine).
func (b Browser) Vouched(sig provenance.Result) bool {
	if !sig.Valid {
		return false
	}
	s := strings.ToLower(sig.Signer)
	for _, m := range append([]string{b.Signer, "microsoft"}, b.Also...) {
		if strings.Contains(s, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// BrowserFile is the change for file, found in browser b's install folder
// with signature sig, which b's maker doesn't vouch for.
func BrowserFile(b Browser, file string, sig provenance.Result, at time.Time) Change {
	what := "put a program that isn't " + b.Name + "'s into " + b.Name + "'s install folder (" + filepath.Base(file) + "): " +
		"that's how stealers get past " + b.Name + "'s App-Bound Encryption, which lets only programs in that folder decrypt its saved passwords and cookies"
	return Change{Kind: KindBrowserFile, At: at, Key: "file " + strings.ToLower(file), Target: file, Browser: b.Name, Setting: file,
		What: what, Signature: sig.String()}
}

// BrowserOf is the browser whose install folder (one of dirs, expanded the
// same way as b.Dirs) holds path.
func BrowserOf(path string, expand func(string) string) (Browser, string, bool) {
	p := strings.ToLower(filepath.Clean(path))
	for _, b := range Browsers {
		for _, d := range b.Dirs {
			dir := strings.ToLower(filepath.Clean(expand(d)))
			if dir == "" || dir == "." {
				continue
			}
			if strings.HasPrefix(p, dir+`\`) || strings.HasPrefix(p, dir+`/`) {
				return b, expand(d), true
			}
		}
	}
	return Browser{}, "", false
}
