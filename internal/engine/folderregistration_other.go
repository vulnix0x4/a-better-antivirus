//go:build !windows

package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/detect"

func (e *Engine) IsVerifiedFolderRegistration(*detect.Access) bool { return false }
