package operate

// Place is where an action of a command may be offered.
type Place int

const (
	// Page means that a page may have it. This gives no access: the list of routes says
	// who may call it.
	Page Place = iota + 1
	// OnlyServer means that only the command on the server has it.
	OnlyServer
)

// Commands says for every command, without the name nuntius, whether a page may
// have it. A new command needs a line here. Only on the server are the commands
// that print or take a secret of the installation, that change who belongs to it
// (servers, names, certificates, administrators), and that run a part of it.
var Commands = map[string]Place{
	"admin add":             OnlyServer, // prints the one-time link
	"admin list":            OnlyServer,
	"admin remove":          OnlyServer,
	"admin reset":           OnlyServer, // prints the one-time link
	"agent":                 OnlyServer,
	"agent token":           OnlyServer,
	"alias add":             Page,
	"alias list":            Page,
	"alias set":             Page,
	"alias-domain add":      Page,
	"alias-domain list":     Page,
	"alias-domain set":      Page,
	"ban allow":             Page,
	"ban list":              Page,
	"ban remove":            Page,
	"dkim activate":         Page,
	"dkim add":              Page, // prints the public part only
	"dkim retire":           Page,
	"dkim show":             Page,
	"domain add":            Page,
	"domain dns":            Page,
	"domain list":           Page,
	"domain sending":        Page,
	"domain set":            Page,
	"edge":                  OnlyServer,
	"front":                 OnlyServer,
	"gate":                  OnlyServer,
	"group add":             Page,
	"group list":            Page,
	"group set":             Page,
	"healthcheck":           OnlyServer,
	"mailbox add":           Page,
	"mailbox list":          Page,
	"mailbox set":           Page,
	"migrate":               OnlyServer,
	"migrate status":        OnlyServer,
	"quarantine delete":     Page,
	"quarantine export":     OnlyServer, // the whole mail as it came, also with a virus
	"quarantine list":       Page,
	"quarantine release":    Page,
	"quarantine retention":  OnlyServer, // no page is planned for it
	"quarantine show":       Page,
	"secrets export":        OnlyServer,
	"secrets restore":       OnlyServer,
	"secrets status":        OnlyServer,
	"send-as add":           Page,
	"send-as list":          Page,
	"send-as set":           Page,
	"sending-limit set":     Page,
	"sending-limit show":    Page,
	"serve":                 OnlyServer,
	"server add":            OnlyServer,
	"server configure":      OnlyServer,
	"server list":           OnlyServer,
	"server remove":         OnlyServer,
	"server roles":          OnlyServer,
	"server token":          OnlyServer,
	"srs rotate":            OnlyServer,
	"status":                Page,
	"tls after-restore":     OnlyServer,
	"tls configure":         OnlyServer,
	"tls import":            OnlyServer,
	"tls renew":             OnlyServer,
	"tls status":            OnlyServer,
	"tls terms":             OnlyServer,
	"trusted-sender add":    Page,
	"trusted-sender list":   Page,
	"trusted-sender remove": Page,
	"web set":               OnlyServer,
}
