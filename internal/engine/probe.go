package engine

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Reads that never count toward a sweep, besides the genuine browser going
// through its fake profile (hostRead):
//
//   - The genuine app at home in a decoy: the real app moved in where ABA had
//     put fake data for it (classify's DecoyOwner), and uses what's in that
//     folder, the baits that live inside the decoy included (the MetaMask
//     wallet inside a fake browser). ABA retires the decoy; meanwhile the app
//     reading and writing its own folder is nothing to report.
//   - A genuine browser looking into another browser's profile to offer an
//     import. Chromium browsers open `Local State` on their first start, and
//     Brave on every start: a newly installed Brave opened the fake Vivaldi,
//     Opera and Yandex `Local State` files one after another and was frozen
//     as a stealer sweeping three apps' data. Firefox, started for the first
//     time, goes further: it opens each one's `Local State`, `Login Data` and
//     `Web Data` (and may open `Bookmarks` and `History`) to see what there
//     is to bring over, and was frozen the same way (the v0.12.0 check).
//
// What an import probe never opens still counts as before, whoever reads it:
// cookies, wallets, tokens, everything outside a browser. A stealer running
// inside a genuine browser takes those too, so it still sweeps; it's only
// the passwords and form data it reads first that no longer count. (A read
// of a browser's own fake profile by that browser isn't a probe: see hostRead
// and atHome.)

// importFiles are the files of a Chromium profile a browser's import probe
// opens (lower case): what it says there is to bring over. Never Cookies.
var importFiles = map[string]bool{
	"login data": true, "ya passman data": true, "web data": true,
	"bookmarks": true, "history": true,
}

// localStateProbe reports whether path is the `Local State` file of a fake
// browser profile (baitID): the file a browser's import probe opens.
func localStateProbe(baitID, path string) bool {
	if !strings.EqualFold(filepath.Base(path), "Local State") {
		return false
	}
	s, ok := baits.ByID(baitID)
	return ok && s.Category == "Browsers" && s.Inside == nil
}

// probeFile reports whether path (of bait baitID) is a file a browser's
// import probe opens in another browser's fake profile; own are the
// browsers the reader could be (a browser in its own fake profile is no
// probe).
func probeFile(baitID, path string, own []baits.Spec) bool {
	if localStateProbe(baitID, path) {
		return true
	}
	if !importFiles[strings.ToLower(filepath.Base(path))] {
		return false
	}
	s, ok := baits.ByID(baitID)
	if !ok || s.Category != "Browsers" {
		return false
	}
	for _, o := range own {
		if o.ID == s.ID {
			return false
		}
	}
	return true
}

// browserCandidates are the catalog's browsers that image could be: its
// program's name, where that browser installs (signature not checked).
func (e *Engine) browserCandidates(image string) []baits.Spec {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil || image == "" {
		return nil
	}
	var out []baits.Spec
	for _, s := range baits.Catalog {
		if s.Category == "Browsers" && s.Signer != "" && len(s.OwnerExes) > 0 && cls.OwnerCandidate(image, e.baitRef(s.ID)) {
			out = append(out, s)
		}
	}
	return out
}

// signedBy reports whether sig is a valid signature whose signer names one
// of specs' makers.
func signedBy(sig provenance.Result, specs []baits.Spec) bool {
	if !sig.Valid {
		return false
	}
	for _, s := range specs {
		if strings.Contains(strings.ToLower(sig.Signer), strings.ToLower(s.Signer)) {
			return true
		}
	}
	return false
}

// importProbe reports whether image (signature sig) opening path (of bait
// baitID) is a genuine browser's import probe (see above).
func (e *Engine) importProbe(image, baitID, path string, sig provenance.Result) bool {
	own := e.browserCandidates(image)
	return len(own) > 0 && probeFile(baitID, path, own) && signedBy(sig, own)
}

// homeCandidates are the decoys whose folder path (of baitID) is in and whose genuine app
// image could be (by its name and where it lives; signature not checked).
func (e *Engine) homeCandidates(image, baitID, path string) []baits.Spec {
	e.mu.Lock()
	cls, cfg := e.classifier, e.cfg
	e.mu.Unlock()
	if cls == nil || cfg == nil || image == "" || embedded(baitID) {
		return nil
	}
	var out []baits.Spec
	for _, s := range baits.Catalog {
		if s.Root == nil || s.Inside != nil || s.Signer == "" || len(s.OwnerExes) == 0 {
			continue
		}
		if root := s.Root(cfg.User); root != "" && paths.Under(path, root) && cls.OwnerCandidate(image, e.baitRef(s.ID)) {
			out = append(out, s)
		}
	}
	return out
}

// atHome reports whether image (signature sig) is the genuine app at home in
// the decoy that path is in (see above).
func (e *Engine) atHome(image, baitID, path string, sig provenance.Result) bool {
	return signedBy(sig, e.homeCandidates(image, baitID, path))
}

// quietAccess reports whether pid (running image) opening path (of baitID)
// is an access that never counts toward a sweep (see above). home is the
// decoy it's the genuine app of, when it's at home in that decoy's folder
// ("" if not). The signature is only checked for a program that could be
// either.
func (e *Engine) quietAccess(image string, pid uint32, baitID, path string) (quiet bool, home string) {
	if live, err := e.Ops.ImagePath(pid); err == nil && live != "" {
		image = live
	}
	own := e.browserCandidates(image)
	probe := len(own) > 0 && probeFile(baitID, path, own)
	homes := e.homeCandidates(image, baitID, path)
	if !probe && len(homes) == 0 {
		return false, ""
	}
	sig := e.Ops.Verify(image)
	for _, s := range homes {
		if signedBy(sig, []baits.Spec{s}) {
			return true, s.ID
		}
	}
	return probe && e.importProbe(image, baitID, path, sig), ""
}
