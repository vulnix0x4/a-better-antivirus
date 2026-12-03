//go:build !windows

package service

import "context"

// trayLoop: only Windows has ABA's icon in the taskbar's corner for now (a
// macOS menu bar item could start here later).
func (s *server) trayLoop(ctx context.Context) {}
