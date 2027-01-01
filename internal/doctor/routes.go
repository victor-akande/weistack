package doctor

// RoutesVersion is incremented whenever a privilege route is added to Routes
// or IsolatedRoutes.
const RoutesVersion = 2

// Routes lists the §4.2 privilege routes checked by doctor in this build.
var Routes = []string{
	"sudo",
	"doas",
	"polkit",
	"container-sockets",
	"groups",
	"file-capabilities",
	"setid-binaries",
	"service-account",
	"server-process",
}

// IsolatedRoutes are the ways to approve one's own requests that doctor
// checks for Isolated, besides Routes.
var IsolatedRoutes = []string{
	"server-port",
	"approvals-port",
	"approver-user",
	"approver-home",
	"approver-browser",
}
