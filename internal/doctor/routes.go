package doctor

// RoutesVersion is incremented whenever a privilege route is added to Routes.
const RoutesVersion = 1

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
