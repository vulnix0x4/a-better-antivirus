package alerts

import "time"

// ClientFix is a Discord app ABA found changed by a stealer (package
// clientfix), and what it did about it.
type ClientFix struct {
	// Client is the app ("Discord", "Discord PTB"…), Path its startup file.
	Client string `json:"client"`
	Path   string `json:"path"`
	// Found is what the file held: "injected" (code of its own), "loader"
	// (it loaded another file on this computer), "mod" (a known client mod).
	Found string `json:"found"`
	Mod   string `json:"mod,omitempty"`
	// Loads are the files it loaded (a loader); Links the web addresses
	// written into the code (where it most likely sends what it takes).
	Loads []string `json:"loads,omitempty"`
	Links []string `json:"links,omitempty"`
	// Changed is when the file was last written.
	Changed time.Time `json:"changed,omitzero"`
	// Restored: Discord's own file is back. Problem says why not, when it
	// should have been.
	Restored bool   `json:"restored"`
	Problem  string `json:"problem,omitempty"`
	// Evidence is the copy of the changed file ABA kept (admin-only).
	Evidence string    `json:"evidence,omitempty"`
	SHA256   string    `json:"sha256,omitempty"`
	Time     time.Time `json:"time"`
}
