package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/detect"

// npmrcNoToken: .npmrc isn't watched on Windows (its folder is the whole
// profile), so there is no read to look into.
func npmrcNoToken(*detect.Access) bool { return false }

func npmrcSame(*detect.Access) bool { return false }
