package doctor

// RoutesVersion is incremented whenever a privilege route is added to Routes.
const RoutesVersion = 1

// Routes lists the privilege routes checked by doctor in this build.
var Routes = []string{
	"server-process",
}
