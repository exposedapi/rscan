package fingerprint

// knownEntries holds the entries each product is known to expose and that usually accept user
// parameters.
//
// There are three criteria for inclusion: the path is written down in the product's
// documentation or in public material, it can be reached without authentication, and the
// parameter value ends up in the page. Whatever does not meet them is left out -- the value of
// this table is in being accurate, not in being large.
// A dozen or so entries per product, which is a completely different thing from a directory
// wordlist that readily runs to tens of thousands of entries.
var knownEntries = map[string][]Entry{
	// The authentication endpoints of WSO2 Identity Server.
	// These few pages render statusMsg straight into the HTML, which is the common problem spot
	// of this product.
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

// EntriesFor returns the known entries of a technology.
func EntriesFor(tech string) []Entry {
	return knownEntries[tech]
}

// KnownTechs returns the names of the technologies that have entries on record, which is handy
// for self-checks and for documentation.
func KnownTechs() []string {
	out := make([]string, 0, len(knownEntries))
	for k := range knownEntries {
		out = append(out, k)
	}
	return out
}

// TotalEntries returns the total number of entries.
func TotalEntries() int {
	n := 0
	for _, v := range knownEntries {
		n += len(v)
	}
	return n
}
