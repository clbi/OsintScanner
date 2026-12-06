package resolve

// CommonLabels is a short built-in list of frequent subdomain names, used
// for light DNS guessing. A longer list can be supplied with --wordlist.
var CommonLabels = []string{
	"www", "mail", "webmail", "smtp", "imap", "pop", "pop3", "mx", "mx1", "mx2",
	"ns", "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
	"vpn", "vpn1", "vpn2", "sslvpn", "remote", "ra", "gw", "gateway", "fw", "firewall",
	"owa", "autodiscover", "exchange", "outlook", "lync", "sip", "teams", "adfs", "sso", "login", "auth", "id", "idp",
	"portal", "intranet", "extranet", "citrix", "rdweb", "rds", "rdp", "vdi", "horizon",
	"api", "api2", "app", "apps", "m", "mobile", "cdn", "static", "assets", "img", "images", "media",
	"dev", "test", "staging", "stage", "uat", "qa", "demo", "beta", "preprod", "sandbox",
	"admin", "cpanel", "whm", "plesk", "panel", "manage", "management",
	"ftp", "sftp", "files", "share", "nas", "backup", "cloud", "drive",
	"git", "gitlab", "github", "jenkins", "ci", "jira", "confluence", "wiki", "docs", "support", "help", "status",
	"shop", "store", "pay", "payment", "blog", "news", "forum", "community", "events",
	"crm", "erp", "hr", "intra", "office", "kundportal", "kund", "extern", "intern",
	"monitor", "grafana", "kibana", "elastic", "prometheus", "zabbix", "nagios",
	"db", "sql", "mysql", "postgres", "redis", "mongo",
	"web", "web1", "web2", "server", "srv", "host", "old", "new", "legacy", "v1", "v2",
}
