package baits

import (
	"errors"
	"strings"
)

// ErrTooBig is what ReadAppFile gives for a file bigger than it was asked
// to read.
var ErrTooBig = errors.New("bigger than ABA reads")

// ErrNotYours is in the error for a file that isn't the person's (nor, for
// an app's file, an administrator's): left alone.
var ErrNotYours = errors.New("isn't yours")

// Blocked reports whether err says a file was made so that ABA won't read it
// the safe way: reached through a link, given another name (a hard link), or
// given to someone else. Nothing about a file being written at that moment
// does that, so it's done on purpose (see clientfix: a stealer hiding what it
// wrote into Discord from ABA).
func Blocked(err error) bool {
	return errors.Is(err, ErrRedirect) || errors.Is(err, ErrNotYours)
}

// BlockedWhy says in a few words what was done to a file for err (one
// Blocked says yes to); any other error as it is.
func BlockedWhy(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNotYours):
		return "the file was given to another owner"
	case errors.Is(err, ErrRedirect) && strings.Contains(err.Error(), "hard link"):
		return "the file was given a second name (a hard link)"
	case errors.Is(err, ErrRedirect):
		return "the file was made a link to somewhere else"
	}
	return err.Error()
}

// maxHash is the most of an app's file HashAppFile reads: a file padded past
// it to keep ABA busy is not hashed (an error).
const maxHash = 1 << 30
