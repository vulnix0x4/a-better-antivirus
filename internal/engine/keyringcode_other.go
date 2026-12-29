//go:build !linux

package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// keyringTampered: the keyring store is Linux's (see keyringcode_linux.go).
func (e *Engine) keyringTampered(*classify.Classifier, *detect.Access) string { return "" }
