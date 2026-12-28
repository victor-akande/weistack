package app

// gcPercent is how far the heap may grow over what is in use before Go
// collects it. WeiStack keeps so little in use that at Go's default, 100,
// a client that lists many resources makes it collect on most requests:
// with 1,000 VPCs that took a third more CPU time than at 150.
const gcPercent = 150

// setGCPace applies gcPercent, unless GOGC is set: then Go has already
// applied what the user chose.
func setGCPace(getenv func(string) string, set func(int) int) {
	if getenv != nil && getenv("GOGC") != "" {
		return
	}
	set(gcPercent)
}
