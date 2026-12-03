package engine

// shadowReason says how a program read a bait it reached through a shadow
// copy (detect.Access.Shadow). It's said, and changes nothing: what reads a
// shadow copy is judged like any other reader (backup programs read every
// file that way, and only administrators and the system can).
func shadowReason(shadow string) string {
	return "it read this file's copy in a shadow copy (" + shadow + "), a snapshot of the drive Windows keeps: a way some stealers get at files that are locked, or watched on the drive"
}
