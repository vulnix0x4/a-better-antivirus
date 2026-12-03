package baits

import "errors"

// ErrTooBig is what ReadAppFile gives for a file bigger than it was asked
// to read.
var ErrTooBig = errors.New("bigger than ABA reads")
