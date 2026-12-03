//go:build !windows

package service

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// armClient: only Windows names the program writing Discord's startup file
// as it writes (an audit rule); elsewhere the file is checked by the health
// check and after each catch.
func (s *server) armClient(config.UserInfo, string) {}

// pruneClients: no rules here to keep a record of.
func (s *server) pruneClients(map[string]bool, []config.UserInfo) {}

// clientBusy: no live watch here.
func clientBusy(string) bool { return false }
