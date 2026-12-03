package install

import (
	"errors"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/elevtrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// elevationSteps undo what the admin prompt traps changed (see package
// elevtrap) on uninstall: the audit rules on people's registries, the audit
// policy they turned on, and the look-alike Windows folder ABA kept.
func elevationSteps() []Step {
	return []Step{{Name: "Removing the admin prompt traps", Soft: true, Run: func() (string, error) {
		st := elevtrap.Open(filepath.Join(paths.DataDir(), "elevation.json"))
		var errs []error
		errs = append(errs, elevtrap.Disarm(st), elevtrap.RestoreAudit(st))
		if m := st.Read().Mock; m != "" {
			errs = append(errs, elevtrap.RemoveMock(m))
		}
		err := errors.Join(errs...)
		if err == nil {
			// All put back. (The tasks on record stay, for a reinstall.)
			st.Update(func(s *elevtrap.State) { s.Audit, s.Keys, s.Mock = nil, nil, "" })
		}
		return "", err
	}}}
}
