// Package fingerprint works out what software a service runs, from what it
// volunteers: HTTP headers, the start page and greeting banners. It only
// reads what a normal client would see; it does not try exploits or guess
// paths.
package fingerprint

import (
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/clbi/OsintScanner/internal/model"
)

// result collects findings for one service.
type result struct {
	sw []model.Software
	os string
}

func (r *result) add(name, version, source string) {
	name = strings.TrimSpace(name)
	version = strings.Trim(strings.TrimSpace(version), "/_-")
	if name == "" {
		return
	}
	for i, s := range r.sw {
		if strings.EqualFold(s.Name, name) {
			if s.Version == "" && version != "" {
				r.sw[i].Version = version
				r.sw[i].Source = source
			}
			return
		}
	}
	r.sw = append(r.sw, model.Software{Name: name, Version: version, Source: source})
}

func (r *result) setOS(os string) {
	if r.os == "" && os != "" {
		r.os = os
	}
}

// fingerprint turns the findings into the model type, or nil if empty.
func (r *result) fingerprint(h *model.HTTPInfo) *model.Fingerprint {
	if len(r.sw) == 0 && r.os == "" && h == nil {
		return nil
	}
	f := &model.Fingerprint{Software: r.sw, OS: r.os, HTTP: h}
	f.Summary = Summary(r.sw)
	return f
}

// Summary is "name version" for each product, joined with commas.
func Summary(sw []model.Software) string {
	parts := make([]string, 0, len(sw))
	for _, s := range sw {
		if s.Version != "" {
			parts = append(parts, s.Name+" "+s.Version)
		} else {
			parts = append(parts, s.Name)
		}
	}
	return strings.Join(parts, ", ")
}

// Signature is a stable form of a fingerprint for comparing runs.
func Signature(f *model.Fingerprint) string {
	if f == nil {
		return ""
	}
	parts := make([]string, 0, len(f.Software))
	for _, s := range f.Software {
		parts = append(parts, strings.TrimSpace(s.Name+" "+s.Version))
	}
	sort.Strings(parts)
	if f.OS != "" {
		parts = append(parts, "OS "+f.OS)
	}
	return strings.Join(parts, ", ")
}

// osNames are distributions that servers put in banners and Server headers.
var osNames = []struct{ marker, name string }{
	{"ubuntu", "Ubuntu"}, {"debian", "Debian"}, {"centos", "CentOS"}, {"red hat", "Red Hat"},
	{"rhel", "Red Hat"}, {"el7", "Red Hat/CentOS 7"}, {"el8", "Red Hat 8"}, {"el9", "Red Hat 9"},
	{"fedora", "Fedora"}, {"freebsd", "FreeBSD"}, {"openbsd", "OpenBSD"}, {"netbsd", "NetBSD"},
	{"suse", "SUSE"}, {"alpine", "Alpine"}, {"raspbian", "Raspbian"}, {"amazon", "Amazon Linux"},
	{"win64", "Windows"}, {"win32", "Windows"}, {"windows", "Windows"}, {"unix", "Unix"},
}

func osFrom(s string) string {
	l := strings.ToLower(s)
	for _, o := range osNames {
		if strings.Contains(l, o.marker) {
			return o.name
		}
	}
	return ""
}

// productToken matches "name/version" as used in Server and X-Powered-By.
var productToken = regexp.MustCompile(`([A-Za-z][\w.+-]*?)(?:/([\w.+-]+))?(?:\s|$)`)

// niceNames fixes the spelling of common products.
var niceNames = map[string]string{
	"nginx": "nginx", "apache": "Apache httpd", "microsoft-iis": "Microsoft IIS", "openresty": "OpenResty",
	"litespeed": "LiteSpeed", "lighttpd": "lighttpd", "caddy": "Caddy", "envoy": "Envoy", "gunicorn": "Gunicorn",
	"uvicorn": "Uvicorn", "werkzeug": "Werkzeug", "jetty": "Jetty", "kestrel": "Kestrel", "cloudflare": "Cloudflare",
	"akamaighost": "Akamai", "amazons3": "Amazon S3", "awselb": "AWS ELB", "gws": "Google Web Server", "gse": "Google",
	"php": "PHP", "asp.net": "ASP.NET", "express": "Express", "next.js": "Next.js", "openssl": "OpenSSL",
	"mod_ssl": "mod_ssl", "mod_wsgi": "mod_wsgi", "python": "Python", "perl": "Perl", "tomcat": "Apache Tomcat",
	"apache-coyote": "Apache Tomcat", "squid": "Squid", "varnish": "Varnish", "haproxy": "HAProxy",
	"traefik": "Traefik", "tengine": "Tengine", "cowboy": "Cowboy", "phusion_passenger": "Phusion Passenger",
	"servlet": "Java Servlet", "jsp": "JSP", "plesk": "Plesk", "pleskwin": "Plesk", "plesklin": "Plesk",
	"vercel": "Vercel", "netlify": "Netlify", "github.com": "GitHub Pages", "ats": "Apache Traffic Server",
	"istio-envoy": "Istio Envoy", "mini_httpd": "mini_httpd", "boa": "Boa", "goahead-webs": "GoAhead",
	"thttpd": "thttpd", "zope": "Zope", "sucuri/cloudproxy": "Sucuri", "ddos-guard": "DDoS-Guard",
}

func niceName(s string) string {
	if n, ok := niceNames[strings.ToLower(s)]; ok {
		return n
	}
	return s
}

// parseProducts reads a header value such as
// "Apache/2.4.57 (Debian) OpenSSL/3.0.11" into products and an OS.
func parseProducts(r *result, value, source string) {
	// Comments in parentheses name the OS or are noise.
	var rest strings.Builder
	depth := 0
	var comment strings.Builder
	for _, c := range value {
		switch {
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
			if depth == 0 {
				r.setOS(osFrom(comment.String()))
				comment.Reset()
				rest.WriteByte(' ')
			}
		case depth > 0:
			comment.WriteRune(c)
		default:
			rest.WriteRune(c)
		}
	}
	plain := strings.TrimSpace(rest.String())
	if plain != "" && !strings.Contains(plain, "/") {
		// "Google Frontend", "Microsoft-IIS": one name, no versions.
		r.add(niceName(plain), "", source)
		return
	}
	for _, m := range productToken.FindAllStringSubmatch(plain+" ", -1) {
		name := m[1]
		if len(name) < 2 || strings.EqualFold(name, "via") {
			continue
		}
		r.add(niceName(name), m[2], source)
	}
}

// interestingHeaders reveal software. They are kept in the result.
var interestingHeaders = []string{
	"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator",
	"X-Drupal-Cache", "X-Drupal-Dynamic-Cache", "X-Varnish", "Via", "X-Served-By", "X-Cache",
	"X-Runtime", "X-Shopify-Stage", "X-Wix-Request-Id", "X-Amz-Cf-Id", "CF-Ray", "X-Vercel-Id",
	"X-Nf-Request-Id", "X-Litespeed-Cache", "X-Pingback", "X-Redirect-By", "MicrosoftSharePointTeamServices",
	"X-OWA-Version", "X-Jenkins", "X-Gitlab-Meta", "X-Confluence-Request-Time", "X-Atlassian-Token",
	"X-Envoy-Upstream-Service-Time", "X-Kong-Proxy-Latency", "X-Akamai-Transformed", "X-Azure-Ref",
	"X-Github-Request-Id", "X-Grafana-Version",
}

// headerHints name a product from a header's presence.
var headerHints = map[string]string{
	"X-Drupal-Cache": "Drupal", "X-Drupal-Dynamic-Cache": "Drupal", "X-Varnish": "Varnish",
	"X-Shopify-Stage": "Shopify", "X-Wix-Request-Id": "Wix", "X-Amz-Cf-Id": "Amazon CloudFront",
	"CF-Ray": "Cloudflare", "X-Vercel-Id": "Vercel", "X-Nf-Request-Id": "Netlify",
	"X-Litespeed-Cache": "LiteSpeed Cache", "X-Pingback": "WordPress", "X-Jenkins": "Jenkins",
	"X-Gitlab-Meta": "GitLab", "X-Confluence-Request-Time": "Atlassian Confluence",
	"X-Envoy-Upstream-Service-Time": "Envoy", "X-Kong-Proxy-Latency": "Kong",
	"X-Akamai-Transformed": "Akamai", "X-Azure-Ref": "Azure Front Door", "X-Github-Request-Id": "GitHub Pages",
}

// cookieHints name a platform from a session cookie name.
var cookieHints = []struct{ prefix, name string }{
	{"PHPSESSID", "PHP"}, {"JSESSIONID", "Java"}, {"ASP.NET_SessionId", "ASP.NET"}, {"ASPSESSIONID", "Classic ASP"},
	{"laravel_session", "Laravel"}, {"ci_session", "CodeIgniter"}, {"wordpress_", "WordPress"}, {"wp-settings", "WordPress"},
	{"_shopify", "Shopify"}, {"BIGipServer", "F5 BIG-IP"}, {"AWSALB", "AWS ALB"}, {"AWSELB", "AWS ELB"},
	{"__cf_bm", "Cloudflare"}, {"csrftoken", "Django"}, {"django_language", "Django"}, {"_rails_session", "Ruby on Rails"},
	{"connect.sid", "Express"}, {"CFID", "ColdFusion"}, {"TS01", "F5 BIG-IP ASM"}, {"citrix_ns_id", "Citrix NetScaler"},
	{"NSC_", "Citrix NetScaler"}, {"SAPWP_active", "SAP"}, {"grafana_session", "Grafana"}, {"_gitlab_session", "GitLab"},
	{"JSESSIONIDSSO", "Java"}, {"MoodleSession", "Moodle"}, {"Drupal.visitor", "Drupal"}, {"SSESS", "Drupal"},
	{"OWA", "Microsoft Outlook Web App"}, {"X-OWA-CANARY", "Microsoft Outlook Web App"}, {"XSRF-TOKEN", ""},
}

// parseHTTP reads headers and the start of the body.
func parseHTTP(r *result, hdr http.Header, body []byte) *model.HTTPInfo {
	info := &model.HTTPInfo{Headers: map[string]string{}}
	for _, k := range interestingHeaders {
		if v := hdr.Get(k); v != "" {
			info.Headers[k] = clean(v, 200)
		}
	}
	if v := hdr.Get("Server"); v != "" {
		parseProducts(r, v, "Server-header")
	}
	if v := hdr.Get("X-Powered-By"); v != "" {
		for _, part := range strings.Split(v, ",") {
			parseProducts(r, part, "X-Powered-By")
		}
	}
	if v := hdr.Get("X-AspNet-Version"); v != "" {
		r.add("ASP.NET", v, "X-AspNet-Version")
	}
	if v := hdr.Get("X-AspNetMvc-Version"); v != "" {
		r.add("ASP.NET MVC", v, "X-AspNetMvc-Version")
	}
	if v := hdr.Get("X-Generator"); v != "" {
		addGenerator(r, v, "X-Generator")
	}
	if v := hdr.Get("X-OWA-Version"); v != "" {
		r.add("Microsoft Exchange OWA", v, "X-OWA-Version")
	}
	if v := hdr.Get("MicrosoftSharePointTeamServices"); v != "" {
		r.add("Microsoft SharePoint", v, "SharePoint-header")
	}
	if v := hdr.Get("X-Jenkins"); v != "" {
		r.add("Jenkins", v, "X-Jenkins")
	}
	if v := hdr.Get("X-Grafana-Version"); v != "" {
		r.add("Grafana", v, "X-Grafana-Version")
	}
	if v := hdr.Get("X-Redirect-By"); v != "" {
		r.add(niceName(v), "", "X-Redirect-By")
	}
	keys := make([]string, 0, len(headerHints))
	for k := range headerHints {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if hdr.Get(k) != "" {
			r.add(headerHints[k], "", k)
		}
	}
	for _, c := range hdr.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		for _, h := range cookieHints {
			if h.name != "" && strings.HasPrefix(name, h.prefix) {
				r.add(h.name, "", "cookie "+name)
				break
			}
		}
	}

	page := string(body)
	if !utf8.ValidString(page) {
		page = strings.ToValidUTF8(page, "")
	}
	if m := titleRE.FindStringSubmatch(page); m != nil {
		info.Title = clean(html.UnescapeString(m[1]), 150)
	}
	for _, m := range metaRE.FindAllStringSubmatch(page, 8) {
		if gen := metaContent(m[0], "generator"); gen != "" {
			addGenerator(r, gen, "meta generator")
		}
	}
	lower := strings.ToLower(page)
	for _, b := range bodyHints {
		if strings.Contains(lower, b.marker) {
			r.add(b.name, "", "startsidan")
		}
	}
	return info
}

var (
	titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	metaRE  = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	attrRE  = regexp.MustCompile(`(?is)(name|content)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	// genRE splits "WordPress 6.4.2" into name and version.
	genRE = regexp.MustCompile(`^(.*?)\s+v?(\d[\w.\-]*)\b`)
)

// metaContent returns the content of a <meta name="want" content="...">.
func metaContent(tag, want string) string {
	var name, content string
	for _, a := range attrRE.FindAllStringSubmatch(tag, -1) {
		v := strings.Trim(a[2], `"'`)
		switch strings.ToLower(a[1]) {
		case "name":
			name = v
		case "content":
			content = v
		}
	}
	if !strings.EqualFold(name, want) {
		return ""
	}
	return html.UnescapeString(content)
}

func addGenerator(r *result, v, source string) {
	v = clean(v, 80)
	if v == "" {
		return
	}
	// "WordPress 6.4.2", "Drupal 10 (https://www.drupal.org)", "Joomla! - Open Source ..."
	if i := strings.IndexAny(v, "(;"); i > 0 {
		v = strings.TrimSpace(v[:i])
	}
	if m := genRE.FindStringSubmatch(v); m != nil {
		r.add(m[1], m[2], source)
		return
	}
	if i := strings.Index(v, " - "); i > 0 {
		v = v[:i]
	}
	r.add(v, "", source)
}

// bodyHints are markers in the start page that name a platform.
var bodyHints = []struct{ marker, name string }{
	{"/wp-content/", "WordPress"}, {"/wp-includes/", "WordPress"}, {"/sites/default/files", "Drupal"},
	{"drupal-settings-json", "Drupal"}, {"/media/jui/", "Joomla"}, {"cdn.shopify.com", "Shopify"},
	{"static.wixstatic.com", "Wix"}, {"squarespace.com", "Squarespace"}, {"/_next/static/", "Next.js"},
	{"__nuxt", "Nuxt"}, {"ng-version=", "Angular"}, {"/typo3conf/", "TYPO3"}, {"/typo3temp/", "TYPO3"},
	{"sitevision", "Sitevision"}, {"episerver", "Optimizely/Episerver"}, {"/owa/auth/", "Microsoft Outlook Web App"},
	{"jenkins-head-icon", "Jenkins"}, {"rcmloginuser", "Roundcube"}, {"pma_username", "phpMyAdmin"},
	{"/umbraco/", "Umbraco"},
}

// bannerRules read products from greeting banners (SSH, FTP, SMTP, ...).
var bannerRules = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`(?i)\bvsFTPd ([\d.]+)`), "vsftpd"},
	{regexp.MustCompile(`(?i)\bProFTPD(?: ([\d.]+[a-z]?))?`), "ProFTPD"},
	{regexp.MustCompile(`(?i)\bPure-FTPd()`), "Pure-FTPd"},
	{regexp.MustCompile(`(?i)\bFileZilla Server(?: (?:version )?([\d.]+\w*))?`), "FileZilla Server"},
	{regexp.MustCompile(`(?i)\bMicrosoft FTP Service()`), "Microsoft IIS FTP"},
	{regexp.MustCompile(`(?i)\bPostfix()`), "Postfix"},
	{regexp.MustCompile(`(?i)\bExim ([\d.]+)`), "Exim"},
	{regexp.MustCompile(`(?i)\bSendmail ([\d.]+)`), "Sendmail"},
	{regexp.MustCompile(`(?i)Microsoft ESMTP MAIL Service(?:, Version: ([\d.]+))?`), "Microsoft Exchange/IIS SMTP"},
	{regexp.MustCompile(`(?i)\bMicrosoft Exchange (?:Server )?(?:\d{4} )?(?:POP3|IMAP4)()`), "Microsoft Exchange"},
	{regexp.MustCompile(`(?i)\bZimbra()`), "Zimbra"},
	{regexp.MustCompile(`(?i)\bHaraka(?:/([\d.]+))?`), "Haraka"},
	{regexp.MustCompile(`(?i)\bOpenSMTPD()`), "OpenSMTPD"},
	{regexp.MustCompile(`(?i)\bMDaemon(?: ([\d.]+))?`), "MDaemon"},
	{regexp.MustCompile(`(?i)\bDovecot()`), "Dovecot"},
	{regexp.MustCompile(`(?i)\bCourier()`), "Courier"},
	{regexp.MustCompile(`(?i)\bCyrus(?: IMAP)?(?: v?([\d.]+))?`), "Cyrus IMAP"},
	{regexp.MustCompile(`(?i)\bmailcow()`), "mailcow"},
	{regexp.MustCompile(`(?i)\b([\d]+\.[\d]+\.[\d]+)-MariaDB`), "MariaDB"},
	{regexp.MustCompile(`(?i)\bMicrosoft SQL Server()`), "Microsoft SQL Server"},
	{regexp.MustCompile(`(?i)^RFB (\d+\.\d+)`), "VNC (RFB)"},
}

// sshSoftware maps the software part of an SSH banner to a product name.
var sshSoftware = map[string]string{
	"openssh": "OpenSSH", "dropbear": "Dropbear", "libssh": "libssh", "cisco": "Cisco SSH",
	"rosssh": "MikroTik RouterOS", "mod_sftp": "ProFTPD mod_sftp", "go": "Go x/crypto/ssh",
	"paramiko": "Paramiko", "openssh_for_windows": "OpenSSH for Windows", "bitvise": "Bitvise SSH",
	"wingftpserver": "Wing FTP Server", "srtssh": "SolarWinds Serv-U", "serv-u": "Serv-U",
	"comware": "HPE Comware", "huawei": "Huawei VRP", "fortissh": "FortiGate", "lancom": "LANCOM",
}

var sshRE = regexp.MustCompile(`^SSH-[\d.]+-(\S+)(?:\s+(.*))?`)

// parseBanner reads products from a greeting banner.
func parseBanner(r *result, banner, service string) {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return
	}
	// The port scanner joins two lines with " | ".
	first, _, _ := strings.Cut(banner, " | ")
	if m := sshRE.FindStringSubmatch(first); m != nil {
		soft := m[1]
		name, ver, _ := strings.Cut(soft, "_")
		if n, ok := sshSoftware[strings.ToLower(soft)]; ok {
			name, ver = n, ""
		} else if n, ok := sshSoftware[strings.ToLower(name)]; ok {
			name = n
		}
		r.add(name, ver, "SSH-banner")
		r.setOS(osFrom(m[2]))
		return
	}
	if strings.HasPrefix(strings.ToLower(first), "http/") {
		// A HEAD reply from the port scan; the Server line may be second.
		for _, line := range strings.Split(banner, " | ") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "server") {
				parseProducts(r, strings.TrimSpace(v), "Server-header")
			}
		}
		return
	}
	for _, rule := range bannerRules {
		if m := rule.re.FindStringSubmatch(banner); m != nil {
			v := ""
			if len(m) > 1 {
				v = m[1]
			}
			r.add(rule.name, v, service+"-banner")
		}
	}
	// MySQL's greeting holds the version near the start: "5.7.44-log" etc.
	if service == "mysql" && len(r.sw) == 0 {
		if m := mysqlRE.FindStringSubmatch(banner); m != nil {
			r.add("MySQL", m[1], "mysql-banner")
		}
	}
	for _, m := range parenRE.FindAllStringSubmatch(banner, 4) {
		r.setOS(osFrom(m[1]))
	}
}

var parenRE = regexp.MustCompile(`\(([^)]{2,40})\)`)

var mysqlRE = regexp.MustCompile(`(\d+\.\d+\.\d+)`)

// clean keeps printable characters and caps the length.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}
