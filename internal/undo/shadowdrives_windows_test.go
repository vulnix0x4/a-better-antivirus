package undo

import (
	"os"
	"strings"
	"testing"
)

// TestLabShadowDrives lists the PC's shadow copies with the disk each is of.
// Only where there's one to list (a throwaway VM, as administrator):
// ABA_UNDO_LAB=1.
func TestLabShadowDrives(t *testing.T) {
	if os.Getenv("ABA_UNDO_LAB") != "1" {
		t.Skip("ABA_UNDO_LAB=1 only (a throwaway VM, as administrator)")
	}
	d, err := ShadowDrives()
	if err != nil {
		t.Fatal(err)
	}
	if len(d) == 0 {
		t.Fatal("no shadow copies listed")
	}
	for dev, disk := range d {
		t.Logf("%s -> %s", dev, disk)
		if !strings.HasPrefix(dev, "harddiskvolumeshadowcopy") || len(disk) != 2 || disk[1] != ':' {
			t.Errorf("%q -> %q", dev, disk)
		}
	}
}
