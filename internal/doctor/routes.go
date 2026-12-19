package doctor

// RoutesVersion is incremented whenever a privilege route is added to Routes.
const RoutesVersion = 1

// RoutesComplete reports whether this build checks the full §4.2 privilege-route
// set. Until all routes are implemented, doctor never reports separated=true.
const RoutesComplete = false

// RoutesIncompleteReason explains why -require separated fails while
// RoutesComplete is false.
const RoutesIncompleteReason = "privilege routes not checked yet"

// Routes lists the privilege routes checked by doctor in this build.
var Routes = []string{
	"server-process",
}
