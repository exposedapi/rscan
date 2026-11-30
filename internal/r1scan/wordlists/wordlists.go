// Package wordlists 提供 r1scan 主动侦察用的词表。
//
// 词表内嵌在二进制里, 不依赖外部文件: 扫描器拷到哪台机器上都能立刻用,
// 也不会因为丢了一个 txt 就静默少扫一大片路径。
// 需要更大的表时用 --dir-wordlist 从外部读, 内部的这份仍然照用。
//
// 挑选原则和"越大越好"相反。目录爆破的每一个词都是一个真实请求,
// 一个十万行的表在有防护的目标上等于自己把自己封掉。所以这里只收:
//
//  1. 生态里普遍存在的默认路径 (admin / api / .git / swagger 这类),
//  2. 企业应用里反复出现的入口形状 (/api/v1、/rest、/graphql、/actuator),
//  3. 备份与配置文件的常见命名 (.env、config.php.bak、www.zip 这类),
//  4. 与框架路由约定一致的探测词 (Spring 的 /actuator/、Next 的 /_next/、Nuxt 的 /_nuxt/)。
//
// 不掺随机字符串, 不掺字典里抄来的长尾词 —— 那些带来的命中率远低于
// 它们消耗的请求预算。
package wordlists

import "strings"

// 目录与页面路径。这些是要在目标根和已发现的目录下逐个试的词。
var dirPaths = []string{
	// ---- 管理与后台 ----
	"admin", "administrator", "admin/login", "admin/index", "admin/home",
	"adminpanel", "admin-panel", "admin_area", "adminarea", "admin-console",
	"manage", "manager", "management", "manage/login", "console", "portal",
	"dashboard", "control", "controlpanel", "backoffice", "back-office",
	"backend", "back-end", "admincp", "admincp.php", "adm", "admin1", "admin2",
	"sysadmin", "siteadmin", "webadmin", "superadmin", "root", "cpanel",
	"login", "signin", "sign-in", "logon", "auth", "authorize", "oauth",
	"register", "signup", "sign-up", "user", "users", "account", "accounts",
	"profile", "my", "me", "member", "members", "membercenter",

	// ---- API ----
	"api", "api/v1", "api/v2", "api/v3", "api/v4", "api/latest", "api/beta",
	"api/internal", "api/private", "api/public", "api/admin", "api/user",
	"api/users", "api/config", "api/health", "api/status", "api/info",
	"apis", "rest", "rest/v1", "rest/v2", "restapi", "api/rest", "graphql",
	"graphiql", "graphql/console", "gql", "query", "rpc", "jsonrpc", "soap",
	"ws", "websocket", "socket.io", "sockjs", "sse", "events", "stream",
	"webhook", "webhooks", "callback", "callbacks", "hook", "hooks",
	"openapi", "openapi.json", "swagger", "swagger-ui", "swagger-ui.html",
	"swagger/index.html", "swagger.json", "swagger.yaml", "swagger/v1/swagger.json",
	"api-docs", "api/docs", "api-docs.json", "docs", "doc", "documentation",
	"redoc", "v2/api-docs", "v3/api-docs", "actuator", "actuator/health",
	"actuator/info", "actuator/env", "actuator/mappings", "actuator/beans",

	// ---- 应用常见入口 ----
	"app", "apps", "application", "web", "webapp", "site", "home", "index",
	"main", "start", "welcome", "default", "search", "find", "list", "query",
	"report", "reports", "reporting", "export", "import", "upload", "uploads",
	"download", "downloads", "file", "files", "attachment", "attachments",
	"media", "assets", "static", "public", "content", "resources", "resource",
	"data", "db", "database", "sql", "log", "logs", "logging", "audit",
	"monitor", "monitoring", "metrics", "stats", "statistics", "status",
	"health", "healthz", "healthcheck", "ping", "version", "info", "about",
	"config", "configuration", "settings", "setting", "preferences", "options",
	"system", "sys", "internal", "private", "secure", "ssl", "cgi-bin",
	"tools", "tool", "utils", "utility", "test", "tests", "testing", "demo",
	"dev", "develop", "development", "stage", "staging", "uat", "qa", "pre",
	"prod", "production", "beta", "alpha", "sandbox", "temp", "tmp", "old",
	"new", "backup", "backups", "bak", "archive", "archives", "legacy",
	"v1", "v2", "v3", "v4", "v5", "latest", "current", "default.aspx",
	"index.php", "index.html", "index.jsp", "index.asp", "index.aspx",
	"home.php", "main.php", "default.php", "sitemap", "sitemap.xml",
	"sitemap_index.xml", "robots.txt", "crossdomain.xml", "clientaccesspolicy.xml",
	"humans.txt", "security.txt", ".well-known/security.txt",

	// ---- 开发者与内容管理 ----
	"wp-admin", "wp-login.php", "wp-content", "wp-includes", "wp-json",
	"wp-json/wp/v2/users", "xmlrpc.php", "wordpress", "joomla", "administrator/index.php",
	"drupal", "typo3", "concrete5", "magento", "shop", "store", "cart",
	"checkout", "payment", "pay", "billing", "invoice", "order", "orders",
	"cms", "cms/admin", "content/manage", "editor", "editors", "author",
	"authors", "category", "categories", "tag", "tags", "comment", "comments",
	"feed", "rss", "atom", "news", "blog", "article", "articles", "post",
	"posts", "page", "pages", "help", "support", "faq", "contact", "contactus",
	"feedback", "ticket", "tickets", "forum", "forums", "board", "bbs",
	"message", "messages", "notification", "notifications", "notice", "notices",
	"announcement", "announcements", "event", "events", "calendar", "schedule",

	// ---- 企业应用的味道 ----
	"erp", "crm", "hrm", "hr", "oa", "sap", "sso", "cas", "saml", "idp",
	"adfs", "ldap", "kerberos", "directory", "org", "organization", "company",
	"department", "departments", "employee", "employees", "staff", "position",
	"job", "jobs", "recruit", "recruitment", "finance", "financial", "budget",
	"expense", "expenses", "purchase", "purchasing", "supplier", "suppliers",
	"vendor", "vendors", "customer", "customers", "client", "clients",
	"project", "projects", "task", "tasks", "workflow", "workflows", "process",
	"approval", "approvals", "contract", "contracts", "document", "documents",
	"knowledge", "wiki", "confluence", "jira", "gitlab", "jenkins", "sonar",
	"nexus", "artifactory", "harbor", "rancher", "kibana", "grafana", "prometheus",
	"zabbix", "nagios", "phpmyadmin", "pma", "adminer", "phpinfo.php", "info.php",
	"server-status", "server-info", "nginx_status", "status.php",

	// ---- 备份与配置 (命中就是高危) ----
	".env", ".env.local", ".env.production", ".env.backup", ".env.bak",
	".git", ".git/config", ".git/HEAD", ".gitignore", ".svn", ".svn/entries",
	".hg", ".DS_Store", ".htaccess", ".htpasswd", ".npmrc", ".dockerignore",
	"docker-compose.yml", "docker-compose.yaml", "Dockerfile", "Makefile",
	"web.config", "app.config", "config.json", "config.yaml", "config.yml",
	"config.xml", "config.php", "config.inc.php", "config.ini", "config.js",
	"settings.py", "settings.json", "application.yml", "application.yaml",
	"application.properties", "bootstrap.properties", "database.yml",
	"credentials", "credentials.json", "secret", "secrets", "keys", "key",
	"id_rsa", "id_rsa.pub", "id_dsa", "private.key", "server.key", "keystore",
	"backup.zip", "backup.tar", "backup.tar.gz", "backup.sql", "backup.sql.gz",
	"backup.rar", "backup.7z", "db.sql", "database.sql", "dump.sql", "data.sql",
	"www.zip", "wwwroot.zip", "web.zip", "site.zip", "app.zip", "src.zip",
	"source.zip", "code.zip", "public.zip", "html.zip", "backup.old", "old.zip",
	"index.php.bak", "index.php.old", "index.php~", "index.php.swp", "index.jsp.bak",
	"index.html.bak", "index.html.old", "config.php.bak", "config.php.old",
	"config.php~", "config.php.swp", "config.bak", ".config.php.swp",
	"1.zip", "1.tar.gz", "test.zip", "test.txt", "test.php", "1.txt", "1.php",
	"phpinfo", "php_info.php", "shell.php", "webshell.php", "cmd.php",
	"upload.php", "uploads.php", "fileupload", "filemanager", "elfinder",
	"ckeditor", "fckeditor", "ueditor", "kindeditor", "tinymce", "uploadify",
	"debug", "debug.php", "trace", "trace.axd", "elmah.axd", "webdav",
	"console.php", "shell", "cmd", "exec", "eval", "run", "system", "info.php.bak",

	// ---- 前端框架约定 ----
	"_next", "_nuxt", "nuxt", "_astro", ".next", "build", "dist", "out",
	"node_modules", "vendor", "packages", "bower_components", "bundle.js",
	"main.js", "app.js", "runtime.js", "chunk.js", "polyfills.js", "vendor.js",
	"js", "css", "img", "images", "fonts", "styles", "scripts", "lib", "libs",

	// ---- 常见 CMS / 中间件控制台 ----
	"coremail", "exchange", "owa", "outlook", "webmail", "mail", "mailbox",
	"roundcube", "squirrelmail", "zimbra", "horde", "webmail/login",
	"jenkins/login", "hudson", "builds", "pipeline", "deploy", "deployment",
	"release", "releases", "artifacts", "mirror", "repo", "repos", "repository",
	"svn", "git", "bitbucket", "stash", "gerrit", "review", "codereview",
	"sonarqube", "bugzilla", "redmine", "mantis", "trac", "mediawiki",
	"phpbb", "discuz", "dedecms", "thinkphp", "laravel", "django", "flask",
	"rails", "symfony", "yii", "codeigniter", "struts", "spring", "springboot",
	"grails", "play", "vertx", "quarkus", "micronaut", "fastapi", "express",
	"nestjs", "koa", "gin", "beego", "echo", "fiber", "actix", "rocket",
}

// 文件扩展名。目录爆破之后对每个"看起来是目录"的前缀再补一轮文件探测。
//
// 只收会泄露信息或可能被当作可执行入口的扩展:
// .js/.css 这类静态资源不在这里 —— 它们由爬虫从页面里读, 爆破它们纯属浪费。
var fileExts = []string{
	".bak", ".old", ".orig", ".save", ".swp", ".swo", ".tmp", ".temp", ".copy",
	".txt", ".log", ".sql", ".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z",
	".gz", ".json", ".xml", ".yml", ".yaml", ".ini", ".conf", ".config",
	".env", ".properties", ".csv", ".xls", ".xlsx", ".pdf", ".doc", ".docx",
	".php", ".jsp", ".asp", ".aspx", ".do", ".action", ".sh", ".py", ".rb",
	".pl", ".cgi", ".gz.bak", ".war", ".jar", ".list", ".map", ".lock",
	".pem", ".key", ".crt", ".pfx", ".p12", ".sqlite", ".db", ".mdb", ".dump",
}

// 备份类文件名的前缀。生成 main.php -> main.php.bak 这类变体。
var backupSuffixes = []string{
	".bak", ".old", ".orig", "~", ".save", ".1", ".2", ".swp", ".copy", ".tmp",
}

// ParamCandidates 是隐藏参数遍历用的候选参数名。
//
// 顺序有意义: 前面的先试。开发天天看见的那批排在后面 ——
// 它们恰恰是被防得最严的; 排在前面的是业务系统里到处都是、
// 却很少有人专门去转义的字段名。
var paramCandidates = []string{
	// ---- 重定向与回跳: XSS 与开放跳转的共同入口 ----
	"url", "redirect", "redirectUrl", "redirect_uri", "redirecturl", "returnUrl",
	"return_url", "returnurl", "return", "ret", "next", "goto", "target",
	"targetUrl", "target_url", "dest", "destination", "destUrl", "link", "linkUrl",
	"back", "backUrl", "backurl", "continue", "forward", "forwardUrl", "to",
	"from", "origin", "referrer", "referer", "ref", "callback", "callbackUrl",
	"callbackurl", "cb", "jsonp", "jsonpcallback", "success", "fail", "error_url",
	"logoutUrl", "loginUrl", "ssoUrl", "service", "serviceUrl", "site", "domain",
	"host", "hostname", "host_url", "server", "base", "baseUrl", "baseurl",

	// ---- 业务主键与标识 ----
	"id", "Id", "ID", "ids", "uid", "uuid", "guid", "key", "keys", "keyid",
	"code", "no", "num", "number", "seq", "serial", "sn", "pk", "fid", "sid",
	"tid", "cid", "pid", "rid", "bid", "mid", "nid", "oid", "gid", "vid",
	"userid", "userId", "user_id", "user", "username", "userName", "user_name",
	"account", "accountId", "account_id", "memberId", "member_id", "customerId",
	"customer_id", "employeeId", "employee_id", "staffId", "tenantId", "tenant_id",
	"orgId", "org_id", "deptId", "dept_id", "groupId", "group_id", "roleId",
	"role_id", "orderId", "order_id", "orderNo", "order_no", "productId",
	"product_id", "itemId", "item_id", "goodsId", "goods_id", "projectId",
	"project_id", "taskId", "task_id", "caseId", "case_id", "fileId", "file_id",
	"docId", "doc_id", "recordId", "record_id", "formId", "form_id", "flowId",
	"flow_id", "processId", "process_id", "instanceId", "instance_id", "bizId",
	"biz_id", "busId", "bus_id", "appId", "app_id", "clientId", "client_id",

	// ---- 搜索、分页、排序: 回显最集中的地方 ----
	"q", "query", "keyword", "keywords", "key_word", "kw", "search", "searchKey",
	"searchText", "searchWord", "wd", "word", "text", "input", "value", "name",
	"title", "subject", "desc", "description", "content", "body", "comment",
	"note", "remark", "message", "msg", "info", "detail", "details", "tag",
	"label", "type", "category", "class", "kind", "mode", "action", "op",
	"operation", "cmd", "command", "do", "event", "method", "func", "function",
	"page", "pageNo", "page_no", "pageNum", "page_num", "pageIndex", "pageindex",
	"pageSize", "page_size", "pagesize", "limit", "size", "count", "offset",
	"start", "begin", "end", "from_index", "rows", "results", "per_page", "perPage",
	"sort", "sortBy", "sort_by", "order", "orderBy", "order_by", "orderby",
	"direction", "asc", "desc_flag", "filter", "where", "field", "fields",
	"columns", "select", "include", "exclude", "expand", "embed", "format",

	// ---- 前端渲染开关: 直接决定数据被当 HTML 还是文本 ----
	"callback", "cdn", "cors", "crossDomain", "crossdomain", "debug", "test",
	"dev", "preview", "view", "display", "render", "template", "tpl", "theme",
	"skin", "style", "css", "layout", "lang", "language", "locale", "region",
	"country", "timezone", "tz", "currency", "encoding", "charset", "version",
	"v", "ver", "rev", "revision", "build", "ts", "timestamp", "time", "date",
	"t", "cache", "nocache", "nocache_", "rand", "random", "nonce", "token",
	"state", "session", "sessionId", "session_id", "sessid", "sid_", "cookie",
	"auth", "apikey", "api_key", "apiKey", "access_token", "accessToken",
	"secret", "sign", "signature", "hash", "checksum", "salt", "iv",
	"source", "src", "channel", "medium", "campaign", "utm_source",
	"utm_medium", "utm_campaign", "utm_term", "utm_content", "share",
	"shareUrl", "share_url", "shortUrl", "short_url", "shorturl", "tinyurl",
	"redirect_to", "redirectTo", "jump", "jumpUrl", "jump_url", "jumpurl",
	"open", "openUrl", "opener", "openurl", "iframe", "frame", "embed_url",
	"path", "file", "filename", "fileName", "file_name", "filepath", "filePath",
	"file_path", "dir", "folder", "download", "downloadUrl", "attach",
	"attachment", "image", "img", "imgUrl", "img_url", "photo", "picture",
	"avatar", "icon", "logo", "banner", "background", "thumbnail", "thumb",
	"width", "height", "w", "h", "x", "y", "z", "lat", "lng", "latitude",
	"longitude", "zoom", "scale", "ratio", "color", "font", "size_",
	"class_name", "className", "id_", "name_", "param", "params", "args",
	"argv", "config", "cfg", "setting", "settings", "option", "options",
	"payload", "data", "json", "xml", "html", "raw", "body_", "text_",
	"email", "mail", "phone", "mobile", "tel", "address", "addr", "zip",
	"postcode", "city", "province", "state_", "country_", "company",
	"department", "position", "job", "comment_id", "reply", "replyId",
}

// serverTechPaths 是"认出这是什么中间件/框架之后"才去试的路径。
// 键是 techs 里的产品名 (crawler.Techs 的 key), 值是要补试的路径。
var serverTechPaths = map[string][]string{
	"spring":        {"actuator", "actuator/health", "actuator/env", "actuator/mappings", "actuator/heapdump", "actuator/httptrace", "actuator/threaddump", "env", "mappings", "beans", "trace", "dump", "jolokia", "jolokia/list", "h2-console", "swagger-ui/index.html"},
	"tomcat":        {"manager/html", "manager/status", "host-manager/html", "examples/", "docs/", "RELEASE-NOTES.txt"},
	"nginx":         {"nginx_status", "server-status", "stub_status", "status"},
	"apache":        {"server-status", "server-info", ".htaccess", ".htpasswd", "cgi-bin/", "icons/"},
	"php":           {"phpinfo.php", "info.php", "phpmyadmin/", "pma/", "adminer.php", "x.php", "t.php"},
	"wordpress":     {"wp-json/wp/v2/users", "wp-json/", "xmlrpc.php", "wp-admin/", "wp-login.php", "wp-content/debug.log", "wp-config.php.bak"},
	"weblogic":      {"console", "console/login/LoginForm.jsp", "wls-wsat/CoordinatorPortType", "uddiexplorer/", "_async/", "bea_wls_internal/"},
	"jboss":         {"jmx-console/", "web-console/", "admin-console/", "status", "invoker/JMXInvokerServlet"},
	"jenkins":       {"script", "manage", "api/json", "cli", "computer/(master)/systemInfo", "systemInfo", "scriptText"},
	"gitlab":        {"api/v4/users", "api/v4/projects", "explore", "help", "-/metrics", "users/sign_in"},
	"grafana":       {"api/health", "api/datasources", "api/users", "login", "public/plugins/"},
	"kibana":        {"app/kibana", "api/status", "api/console/api_server", "app/monitoring"},
	"docker":        {"version", "info", "containers/json", "images/json", "v1.24/containers/json"},
	"kubernetes":    {"api", "api/v1", "api/v1/namespaces", "apis", "healthz", "metrics", "version", "api/v1/namespaces/default/pods"},
	"consul":        {"v1/catalog/services", "v1/agent/self", "ui/", "v1/kv/"},
	"etcd":          {"v2/keys/", "v3/kv/range", "version", "health"},
	"redis":         {"info", "health"},
	"elasticsearch": {"_cat/indices", "_cluster/health", "_nodes", "_search?q=*", "_all/_search"},
	"minio":         {"minio/health/live", "minio/", "api/v1/buckets"},
	"rabbitmq":      {"api/overview", "api/queues", "api/nodes", "#/"},
	"fastapi":       {"docs", "redoc", "openapi.json"},
	"django":        {"admin/", "admin/login/", "api/", "__debug__/"},
	"laravel":       {"telescope", "horizon", "storage/logs/laravel.log", "_debugbar/open", "log-viewer"},
	"rails":         {"rails/info/routes", "rails/info/properties", "sidekiq", "admin"},
	"nextjs":        {"_next/static/", "api/", "_next/data/"},
	"nuxt":          {"_nuxt/", "api/", "__nuxt/"},
	"aspnet":        {"trace.axd", "elmah.axd", "WebResource.axd", "ScriptResource.axd", "admin/"},
	"struts":        {"struts/utils/", "index.action", "login.action", "showcase.action"},
	"shiro":         {"login;jsessionid=x", "doLogin", "logout"},
	"thinkphp":      {"index.php?s=index/index", "index.php/admin", "public/index.php"},
	"discuz":        {"admin.php", "member.php", "forum.php", "uc_server/", "api/"},
	"phpmyadmin":    {"index.php", "sql.php", "setup/", "doc/html/"},
	"harbor":        {"api/v2.0/projects", "api/v2.0/users", "c/login", "harbor/projects"},
	"zabbix":        {"zabbix.php", "api_jsonrpc.php", "index.php", "chart2.php"},
	"nacos":         {"nacos/", "nacos/v1/auth/users", "nacos/v1/console/namespaces", "nacos/v1/ns/operator/metrics"},
	"eureka":        {"eureka/", "eureka/apps", "eureka/apps/delta"},
	"druid":         {"druid/index.html", "druid/sql.html", "druid/websession.html", "druid/api.html"},
	"swagger":       {"swagger-ui.html", "swagger-ui/index.html", "swagger/index.html", "swagger.json", "v2/api-docs", "v3/api-docs", "openapi.json", "doc.html", "swagger-resources"},
}

// DirPaths 返回目录与页面路径词表。
func DirPaths() []string { return append([]string(nil), dirPaths...) }

// FileExts 返回文件扩展名补测表。
func FileExts() []string { return append([]string(nil), fileExts...) }

// BackupSuffixes 返回备份文件名后缀。
func BackupSuffixes() []string { return append([]string(nil), backupSuffixes...) }

// ParamCandidates 返回隐藏参数遍历的候选参数名。
func ParamCandidates() []string { return append([]string(nil), paramCandidates...) }

// TechPaths 返回某个技术栈对应的补充路径; 认不出来时返回 nil。
//
// 匹配按子串做, 因为 crawler 那边的技术名带版本和厂商前缀
// (例如 "Apache Tomcat 9" / "Spring Boot 2.7")。
func TechPaths(tech string) []string {
	low := strings.ToLower(tech)
	var out []string
	for key, paths := range serverTechPaths {
		if strings.Contains(low, key) {
			out = append(out, paths...)
		}
	}
	return out
}

// TechKeys 返回词表里认得的所有技术关键字, 供启动信息与测试使用。
func TechKeys() []string {
	out := make([]string, 0, len(serverTechPaths))
	for k := range serverTechPaths {
		out = append(out, k)
	}
	return out
}

// ParamGroups 把候选参数按用途分组返回, 便于分批控制请求量。
//
// 顺序就是上面那段注释里的顺序: 重定向与回跳 -> 业务主键 -> 搜索分页 -> 渲染开关。
// 前两组命中 XSS 的概率最高 (回显页面多、转义差), 请求预算不够时
// 保证它们先跑完。分组只按位置切, 不重排, 所以组内的先后关系与全表一致。
func ParamGroups() [][]string {
	const perGroup = 96
	var out [][]string
	for i := 0; i < len(paramCandidates); i += perGroup {
		end := i + perGroup
		if end > len(paramCandidates) {
			end = len(paramCandidates)
		}
		out = append(out, paramCandidates[i:end])
	}
	return out
}
