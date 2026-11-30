package fingerprint

// knownEntries 是各产品已知会暴露、且通常接受用户参数的入口。
//
// 收录标准有三条: 路径写在产品文档或公开资料里、无需认证即可访问、
// 参数取值会进入页面。不满足的不收 —— 这个表的价值在于准, 不在于多。
// 每个产品十来条, 和动辄几万条的目录字典是完全不同的东西。
var knownEntries = map[string][]Entry{
	// WSO2 Identity Server 的认证端点。
	// 这几个页面把 statusMsg 直接渲染进 HTML, 是这个产品的常见问题点。
	"WSO2": {
		{Path: "/authenticationendpoint/error.do", Params: []string{"status", "statusMsg"}},
		{Path: "/authenticationendpoint/retry.do", Params: []string{"status", "statusMsg"}},
		{Path: "/authenticationendpoint/login.do", Params: []string{"status", "statusMsg", "sessionDataKey"}},
		{Path: "/authenticationendpoint/oauth2_error.do", Params: []string{"oauthErrorCode", "oauthErrorMsg"}},
		{Path: "/authenticationendpoint/samlsso_notification.do", Params: []string{"status", "statusMsg"}},
		{Path: "/authenticationendpoint/x509_certificate_error.do", Params: []string{"status", "statusMsg"}},
		{Path: "/oauth2/authorize", Params: []string{"client_id", "redirect_uri", "response_type", "scope", "state"}},
		{Path: "/commonauth", Params: []string{"sessionDataKey"}},
	},

	"SpringBoot": {
		{Path: "/error", Params: []string{"message", "trace", "status"}},
		{Path: "/login", Params: []string{"error", "logout", "redirect"}},
		{Path: "/actuator/env", Params: nil},
	},

	"Tomcat": {
		{Path: "/examples/servlets/servlet/RequestParamExample", Params: []string{"firstname", "lastname"}},
		{Path: "/examples/jsp/", Params: nil},
	},

	"WordPress": {
		{Path: "/", Params: []string{"s"}},
		{Path: "/wp-login.php", Params: []string{"redirect_to", "action", "loggedout"}},
		{Path: "/wp-admin/admin-ajax.php", Params: []string{"action", "s"}},
	},

	"Drupal": {
		{Path: "/search/node", Params: []string{"keys"}},
		{Path: "/user/login", Params: []string{"destination"}},
		{Path: "/user/password", Params: []string{"name"}},
	},

	"Jenkins": {
		{Path: "/login", Params: []string{"from"}},
		{Path: "/search", Params: []string{"q"}},
	},

	"Keycloak": {
		{Path: "/realms/master/protocol/openid-connect/auth",
			Params: []string{"client_id", "redirect_uri", "response_type", "state", "scope"}},
		{Path: "/auth/realms/master/protocol/openid-connect/auth",
			Params: []string{"client_id", "redirect_uri", "response_type", "state", "scope"}},
	},

	"Liferay": {
		{Path: "/c/portal/login", Params: []string{"redirect"}},
		{Path: "/web/guest/home", Params: []string{"p_p_id", "p_p_state"}},
	},

	"Grafana": {
		{Path: "/login", Params: []string{"redirect"}},
	},

	"ASPNET": {
		{Path: "/Account/Login", Params: []string{"ReturnUrl"}},
		{Path: "/login.aspx", Params: []string{"ReturnUrl"}},
		{Path: "/Default.aspx", Params: []string{"ReturnUrl", "id"}},
	},

	"Django": {
		{Path: "/admin/login/", Params: []string{"next"}},
		{Path: "/accounts/login/", Params: []string{"next"}},
	},

	"Rails": {
		{Path: "/users/sign_in", Params: []string{"redirect_to"}},
	},

	"Struts": {
		{Path: "/login.action", Params: []string{"message", "redirect"}},
	},

	"Joomla": {
		{Path: "/index.php", Params: []string{"searchword", "option", "view", "return"}},
	},
}

// EntriesFor 返回某个技术已知的入口。
func EntriesFor(tech string) []Entry {
	return knownEntries[tech]
}

// KnownTechs 返回收录了入口的技术名, 便于自检与文档。
func KnownTechs() []string {
	out := make([]string, 0, len(knownEntries))
	for k := range knownEntries {
		out = append(out, k)
	}
	return out
}

// TotalEntries 返回入口总条数。
func TotalEntries() int {
	n := 0
	for _, v := range knownEntries {
		n += len(v)
	}
	return n
}
