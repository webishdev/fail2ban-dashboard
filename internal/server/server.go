package server

import (
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html/template"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	textTemplate "text/template"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/extractors"
	"github.com/gofiber/fiber/v3/log"
	"github.com/gofiber/fiber/v3/middleware/basicauth"
	"github.com/gofiber/fiber/v3/middleware/csrf"
	"github.com/gofiber/fiber/v3/middleware/session"
	"github.com/webishdev/fail2ban-dashboard/internal/config"
	"github.com/webishdev/fail2ban-dashboard/internal/geoip"
	"github.com/webishdev/fail2ban-dashboard/internal/models"
	oauth "github.com/webishdev/fail2ban-dashboard/internal/oauth2"
	"github.com/webishdev/fail2ban-dashboard/internal/store"
	"github.com/webishdev/fail2ban-dashboard/internal/track"
)

//go:embed resources/css/daisyui@5.css
var daisyUiCSSFile []byte

//go:embed resources/css/themes.css
var themesUiCSSFile []byte

//go:embed resources/css/main.css
var mainCSSFile []byte

//go:embed resources/js/browser@4.js
var tailwindJSFile []byte

//go:embed resources/images/favicon.ico
var faviconICOFile []byte

//go:embed resources/images/fail2ban-dashboard-mascot_250.png
var mascotPNGFile []byte

//go:embed resources/index.html
var indexHtml []byte

//go:embed resources/detail.html
var detailHtml []byte

//go:embed resources/login.html
var loginHtml []byte

//go:embed resources/partial_jailcard.html
var jailCardHtml []byte

//go:embed resources/partial_jaildetail.html
var jailDetailHtml []byte

//go:embed resources/partial_banned.html
var bannedHtml []byte

//go:embed resources/partial_head.html
var headHtml []byte

//go:embed resources/partial_header.html
var headerHtml []byte

//go:embed resources/partial_chart.html
var chartHtml []byte

//go:embed resources/flags.css
var flagsCss []byte

const csrfFormField = "_csrf"

const (
	statusBanned   = "banned"
	statusUnbanned = "unbanned"
	statusInvalid  = "invalid"
	statusFailed   = "failed"
)

// flash message keys to show the result of a ban action once after the redirect
const (
	flashStatus  = "status"
	flashAddress = "address"
	flashJails   = "jails"
)

type Sorted struct {
	Order string
	Class string
}

type baseData struct {
	Version         string
	Fail2BanVersion string
	BasePath        string
	CountryCodes    template.URL
	HasBanned       bool
	Banned          []models.BanEntry
	Authenticated   bool
	ManualRefresh   bool
}

type indexData struct {
	baseData
	BannedSum     int
	Jails         []models.Jail
	Chart         *chartData
	CanBan        bool
	CSRFToken     string
	Status        string
	StatusAddress string
	StatusJails   string
}

type loginData struct {
	baseData
}

type detailData struct {
	baseData
	OrderAddress  Sorted
	OrderPenalty  Sorted
	OrderStarted  Sorted
	OrderEnds     Sorted
	Jail          models.Jail
	Chart         *chartData
	BannedRows    []bannedRow
	CanBan        bool
	CanUnban      bool
	CSRFToken     string
	Status        string
	StatusAddress string
}

type bannedRow struct {
	models.BanEntry
	CanUnban bool
}

func generateRandomPassword() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "default-password-change-me"
	}
	return hex.EncodeToString(b)
}

func RegisterDashboardEndpoints(app *fiber.App, dataStore *store.DataStore, geoIP *geoip.GeoIP, configuration *config.Configuration, tracker *track.Tracker) error {

	// Initialize the in-memory session store
	sessionStore := session.NewStore(session.Config{})

	templateFunctions := template.FuncMap{
		"safe": func(s string) template.URL {
			safe := template.URL(s)
			return safe
		},
		"time": func(t time.Time) string {
			return formatTime(t)
		},
		"formatPenalty": func(p string) string {
			if p == "-1" {
				return "permanent"
			}
			return p
		},
	}

	indexTemplate, detailTemplate, flagsTemplate, err := parseTemplates(templateFunctions)
	if err != nil {
		return err
	}

	if configuration.AuthUser != "" || configuration.AuthPassword != "" {
		log.Info("Basic authentication enabled")
		if configuration.AuthUser == "" {
			configuration.AuthUser = "admin"
		}
		log.Infof("Basic authentication username set to %s", configuration.AuthUser)
		if configuration.AuthPassword == "" {
			configuration.AuthPassword = generateRandomPassword()
			log.Infof("Basic authentication password set to %s", configuration.AuthPassword)
		}

		app.Use(basicauth.New(basicauth.Config{
			Authorizer: func(user, password string, c fiber.Ctx) bool {
				return user == configuration.AuthUser && password == configuration.AuthPassword
			},
		}))
	}

	cleanedBasePath := path.Clean(configuration.BasePath)
	dashboard := app.Group(cleanedBasePath)
	basePathForTemplate := cleanBasePathForTemplate(cleanedBasePath)

	hasOAuth2Values, oauthValidationErr := oauth.ValidateOAuth2Config(configuration)

	if hasOAuth2Values && oauthValidationErr == nil {
		oauthConfig := oauth.GetOAuth2Config(configuration, basePathForTemplate)

		loginTemplate, loginTemplateError := template.New("login").Funcs(templateFunctions).Parse(string(loginHtml))
		if loginTemplateError != nil {
			return loginTemplateError
		}

		// value isn't needed in code as it is used in the index template
		_, loginHeadTemplateError := loginTemplate.New("head").Parse(string(headHtml))
		if loginHeadTemplateError != nil {
			return loginHeadTemplateError
		}

		// value isn't needed in code as it is used in the index template
		_, loginHeaderTemplateError := loginTemplate.New("header").Parse(string(headerHtml))
		if loginHeaderTemplateError != nil {
			return loginHeaderTemplateError
		}

		dashboard.Get(oauth.LoginEndpoint, func(c fiber.Ctx) error {
			sess, _ := sessionStore.Get(c)
			isAuthenticated := sess.Get("authenticated") != nil
			if isAuthenticated {
				if basePathForTemplate == "" {
					return c.SendStatus(fiber.StatusNotFound)
				}
				return c.Redirect().To(basePathForTemplate)
			}
			data := &loginData{
				Version:       configuration.Version,
				BasePath:      basePathForTemplate,
				Authenticated: isAuthenticated,
			}

			var sb strings.Builder
			err := loginTemplate.Execute(&sb, data)
			if err != nil {
				return err
			}
			c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)
			return c.SendString(sb.String())
		})

		dashboard.Post(oauth.LoginEndpoint, func(c fiber.Ctx) error {
			return oauth.RedirectToOAuth(c, sessionStore, oauthConfig)
		})

		dashboard.Get(oauth.LogoutEndpoint, func(c fiber.Ctx) error {
			return oauth.Logout(c, sessionStore, basePathForTemplate)
		})

		dashboard.Use(oauth.CreateOAuth2Middleware(sessionStore, basePathForTemplate))
		dashboard.Get(oauth.CallBackEndpoint, oauth.CreateOAuth2CallbackHandler(sessionStore, oauthConfig, configuration.OAuth2TimeoutMinutes))
	} else if hasOAuth2Values {
		return oauthValidationErr
	}

	registerCSRFMiddleware(dashboard, configuration, basePathForTemplate)

	dashboard.Get("images/favicon.ico", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "image/vnd.microsoft.icon")
		return c.Send(faviconICOFile)
	})

	dashboard.Get("images/mascot.png", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "image/png")
		return c.Send(mascotPNGFile)
	})

	dashboard.Get("css/main.css", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "text/css")
		return c.Send(mainCSSFile)
	})

	dashboard.Get("css/daisyui@5.css", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "text/css")
		return c.Send(daisyUiCSSFile)
	})

	dashboard.Get("css/themes.css", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "text/css")
		return c.Send(themesUiCSSFile)
	})

	dashboard.Get("css/flags.css", func(c fiber.Ctx) error {
		codeQuery := c.Query("c")
		if codeQuery == "" {
			c.Set(fiber.HeaderContentType, "text/css")
			return c.SendString("")
		}
		countryCodeValues := strings.Split(codeQuery, ",")

		countryCodes := make(map[string]string)

		for _, countryCode := range countryCodeValues {
			countryCodes[countryCode] = Flags[strings.ToUpper(countryCode)]
		}

		var sb strings.Builder
		err := flagsTemplate.Execute(&sb, countryCodes)
		if err != nil {
			return err
		}
		c.Set(fiber.HeaderContentType, "text/css")
		return c.SendString(sb.String())
	})

	dashboard.Get("js/browser@4.js", func(c fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJavaScript)
		return c.Send(tailwindJSFile)
	})

	dashboard.Get("/", func(c fiber.Ctx) error {
		sess, _ := sessionStore.Get(c)
		isAuthenticated := sess.Get("authenticated") != nil

		accessLog(configuration.TrustProxyHeaders, "overview", c)
		jails := dataStore.GetJails()

		sum := 0

		banned := make([]models.BanEntry, 0)
		for _, jail := range jails {
			sum += len(jail.BannedEntries)
			banned = append(banned, jail.BannedEntries...)
		}

		countryCodes := make([]string, 0)

		for index, ban := range banned {
			countryCode, exists := geoIP.Lookup(ban.Address)
			if exists {
				ban.CountryCode = countryCode
				countryCodes = append(countryCodes, countryCode)
			} else {
				ban.CountryCode = "unknown"
			}
			banned[index] = ban
		}

		data := &indexData{
			Version:         configuration.Version,
			Fail2BanVersion: configuration.Fail2BanVersion,
			BasePath:        basePathForTemplate,
			CountryCodes:    flagsStylesheetURL(countryCodes),
			HasBanned:       len(banned) > 0,
			Banned:          banned,
			Authenticated:   isAuthenticated,
			BannedSum:       sum,
			Jails:           jails,
			Chart:           buildChart(tracker, ""),
			CanBan:          configuration.AllowBanAll,
			CSRFToken:       csrf.TokenFromContext(c),
			Status:          c.Redirect().Message(flashStatus).Value,
			StatusAddress:   c.Redirect().Message(flashAddress).Value,
			StatusJails:     c.Redirect().Message(flashJails).Value,
			ManualRefresh:   configuration.AllowBanAll,
		}

		var sb strings.Builder
		err := indexTemplate.Execute(&sb, data)
		if err != nil {
			return err
		}
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)
		return c.SendString(sb.String())
	})

	registerBanEndpoints(dashboard, dataStore, configuration, basePathForTemplate)

	dashboard.Get("/jail/:jail", func(c fiber.Ctx) error {
		sess, _ := sessionStore.Get(c)
		isAuthenticated := sess.Get("authenticated") != nil

		jailName := c.Params("jail")
		name := fmt.Sprintf("%s details", jailName)
		accessLog(configuration.TrustProxyHeaders, name, c)

		jailByName, exists := dataStore.GetJailByName(jailName)

		if !exists {
			return c.Status(404).SendString("Jail not found")
		}

		banned := make([]models.BanEntry, 0)
		banned = append(banned, jailByName.BannedEntries...)

		countryCodes := make([]string, 0)

		for index, ban := range banned {
			countryCode, exists := geoIP.Lookup(ban.Address)
			if exists {
				ban.CountryCode = countryCode
				countryCodes = append(countryCodes, countryCode)
			} else {
				ban.CountryCode = "unknown"
			}
			banned[index] = ban
		}

		sorting := c.Query("sorting", "ends")
		order := c.Query("order", "asc")

		sort.Slice(banned, sortSlice(sorting, order, banned))

		canBan := configuration.CanBan(jailName)
		canUnban := configuration.CanUnban(jailName)
		csrfToken := csrf.TokenFromContext(c)

		bannedRows := make([]bannedRow, len(banned))
		for index, ban := range banned {
			bannedRows[index] = bannedRow{
				BanEntry: ban,
				CanUnban: canUnban,
			}
		}

		detail := &detailData{
			Version:         configuration.Version,
			Fail2BanVersion: configuration.Fail2BanVersion,
			BasePath:        basePathForTemplate,
			CountryCodes:    flagsStylesheetURL(countryCodes),
			HasBanned:       len(banned) > 0,
			Banned:          banned,
			Authenticated:   isAuthenticated,
			OrderAddress:    toggleSortOrder("address", sorting, order),
			OrderPenalty:    toggleSortOrder("penalty", sorting, order),
			OrderStarted:    toggleSortOrder("started", sorting, order),
			OrderEnds:       toggleSortOrder("ends", sorting, order),
			Jail:            jailByName,
			Chart:           buildChart(tracker, jailName),
			BannedRows:      bannedRows,
			CanBan:          canBan,
			CanUnban:        canUnban,
			CSRFToken:       csrfToken,
			Status:          c.Redirect().Message(flashStatus).Value,
			StatusAddress:   c.Redirect().Message(flashAddress).Value,
			ManualRefresh:   canBan,
		}

		var sb strings.Builder
		err := detailTemplate.Execute(&sb, detail)
		if err != nil {
			return err
		}
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)
		return c.SendString(sb.String())
	})

	dataStore.Start()

	return nil
}

// registerCSRFMiddleware protects the ban and unban forms, only needed when any ban action is enabled.
func registerCSRFMiddleware(dashboard fiber.Router, configuration *config.Configuration, basePath string) {
	if !configuration.HasBanActions() {
		return
	}
	dashboard.Use(csrf.New(csrf.Config{
		Extractor:      extractors.FromForm(csrfFormField),
		CookieHTTPOnly: true,
		CookiePath:     basePath,
	}))
}

func registerBanEndpoints(dashboard fiber.Router, dataStore *store.DataStore, configuration *config.Configuration, basePath string) {
	if !configuration.HasBanActions() {
		return
	}
	if configuration.AllowBanAll {
		dashboard.Post("/ban", func(c fiber.Ctx) error {
			return handleBanAllAction(c, dataStore, configuration, basePath)
		})
	}

	dashboard.Post("/jail/:jail/ban", func(c fiber.Ctx) error {
		return handleBanAction(c, dataStore, configuration, basePath, false)
	})

	dashboard.Post("/jail/:jail/unban", func(c fiber.Ctx) error {
		return handleBanAction(c, dataStore, configuration, basePath, true)
	})
}

// handleBanAllAction bans the address from the submitted form in all jails
// and redirects back to the overview page with the result as flash message.
func handleBanAllAction(c fiber.Ctx, dataStore *store.DataStore, configuration *config.Configuration, basePath string) error {
	accessLog(configuration.TrustProxyHeaders, "ban all", c)

	status := statusBanned
	failedJails := make([]string, 0)

	address, valid := parseAddress(c.FormValue("address"))
	if valid {
		for _, jail := range dataStore.GetJails() {
			if err := dataStore.BanIP(jail.Name, address); err != nil {
				log.Errorf("Could not ban '%s' in jail '%s': %s", address, jail.Name, err)
				failedJails = append(failedJails, jail.Name)
			} else {
				log.Infof("Banned '%s' in jail '%s'", address, jail.Name)
			}
		}
		if len(failedJails) > 0 {
			status = statusFailed
		}
	} else {
		log.Warnf("Rejected ban in all jails, invalid address '%s'", c.FormValue("address"))
		status = statusInvalid
	}

	return c.Redirect().
		With(flashStatus, status).
		With(flashAddress, address).
		With(flashJails, strings.Join(failedJails, ", ")).
		Status(fiber.StatusSeeOther).
		To(basePath)
}

// handleBanAction bans or unbans the address from the submitted form in the jail
// and redirects back to the jail detail page with the result as flash message,
// so it is shown only once and not kept in the URL.
func handleBanAction(c fiber.Ctx, dataStore *store.DataStore, configuration *config.Configuration, basePath string, unban bool) error {
	jailName := c.Params("jail")
	action := "ban"
	if unban {
		action = "unban"
	}
	accessLog(configuration.TrustProxyHeaders, fmt.Sprintf("%s %s", jailName, action), c)

	if _, exists := dataStore.GetJailByName(jailName); !exists {
		return c.Status(fiber.StatusNotFound).SendString("Jail not found")
	}

	allowed := configuration.CanBan(jailName)
	if unban {
		allowed = configuration.CanUnban(jailName)
	}
	if !allowed {
		log.Warnf("Rejected %s in jail '%s', action not allowed", action, jailName)
		return c.Status(fiber.StatusForbidden).SendString("Action not allowed")
	}

	status := statusBanned
	if unban {
		status = statusUnbanned
	}

	address, valid := parseAddress(c.FormValue("address"))
	switch {
	case !valid:
		log.Warnf("Rejected %s in jail '%s', invalid address '%s'", action, jailName, c.FormValue("address"))
		status = statusInvalid
	case unban:
		if err := dataStore.UnbanIP(jailName, address); err != nil {
			log.Errorf("Could not unban '%s' in jail '%s': %s", address, jailName, err)
			status = statusFailed
		} else {
			log.Infof("Unbanned '%s' in jail '%s'", address, jailName)
		}
	default:
		if err := dataStore.BanIP(jailName, address); err != nil {
			log.Errorf("Could not ban '%s' in jail '%s': %s", address, jailName, err)
			status = statusFailed
		} else {
			log.Infof("Banned '%s' in jail '%s'", address, jailName)
		}
	}

	return c.Redirect().
		With(flashStatus, status).
		With(flashAddress, address).
		Status(fiber.StatusSeeOther).
		To(basePath + "jail/" + url.PathEscape(jailName))
}

// parseAddress validates an IPv4 or IPv6 address and returns its canonical form.
func parseAddress(value string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func sortSlice(sorting string, order string, banned []models.BanEntry) func(i, j int) bool {
	switch {
	case sorting == "address" && order == "desc":
		return func(i, j int) bool {
			first := ipToUint32(banned[i].Address)
			second := ipToUint32(banned[j].Address)
			return first > second
		}
	case sorting == "address" && order == "asc":
		return func(i, j int) bool {
			first := ipToUint32(banned[i].Address)
			second := ipToUint32(banned[j].Address)
			return first < second
		}
	case sorting == "jail" && order == "desc":
		return func(i, j int) bool {
			return banned[i].JailName > banned[j].JailName
		}
	case sorting == "jail" && order == "asc":
		return func(i, j int) bool {
			return banned[i].JailName < banned[j].JailName
		}
	case sorting == "penalty" && order == "desc":
		return func(i, j int) bool {
			first := penaltyToUint64(banned[i].CurrentPenalty)
			second := penaltyToUint64(banned[j].CurrentPenalty)
			return first > second
		}
	case sorting == "penalty" && order == "asc":
		return func(i, j int) bool {
			first := penaltyToUint64(banned[i].CurrentPenalty)
			second := penaltyToUint64(banned[j].CurrentPenalty)
			return first < second
		}
	case sorting == "started" && order == "desc":
		return func(i, j int) bool {
			return banned[i].BannedAt.After(banned[j].BannedAt)
		}
	case sorting == "started" && order == "asc":
		return func(i, j int) bool {
			return banned[i].BannedAt.Before(banned[j].BannedAt)
		}
	case sorting == "ends" && order == "desc":
		return func(i, j int) bool {
			return banned[i].BanEndsAt.After(banned[j].BanEndsAt)
		}
	case sorting == "ends" && order == "asc":
	default:
	}

	return func(i, j int) bool {
		return banned[i].BanEndsAt.Before(banned[j].BanEndsAt)
	}
}

func toggleSortOrder(current string, sorting string, order string) Sorted {
	if current == sorting {
		if order == "asc" {
			return Sorted{"desc", "arrow-down"}
		}
		return Sorted{"asc", "arrow-up"}
	}
	return Sorted{"asc", "arrows-up-down"}
}

func formatTime(t time.Time) string {
	now := time.Now()

	// Truncate to remove time portion for day comparison
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	target := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())

	daysDiff := int(target.Sub(today).Hours() / 24)

	switch daysDiff {
	case 0:
		return t.Format("15:04:05") // Today
	case -1, 1:
		return t.Format("02.01.2006 15:04:05") // Yesterday or Tomorrow
	default:
		return t.Format("02.01.2006") // Other days
	}
}

func ipToUint32(address string) uint32 {
	ip := net.ParseIP(address)
	ip = ip.To4()
	if ip == nil {
		return 0 // or handle invalid IP
	}
	return binary.BigEndian.Uint32(ip)
}

func penaltyToUint64(penalty string) int64 {
	i64, err := strconv.ParseInt(penalty, 10, 64) // base 10, 64-bit int
	if err != nil {
		return 0
	}
	return i64
}

func firstNonEmpty(def string, vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return def
}

func cleanBasePathForTemplate(basePath string) string {
	if !strings.HasSuffix(basePath, "/") {
		basePath += "/"
	}
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	return basePath
}

func accessLog(trustProxyHeaders bool, name string, c fiber.Ctx) {
	remoteIP := c.IP()
	additionalInfo := ""
	if trustProxyHeaders {
		xff := c.Get("X-Forwarded-For")
		xri := c.Get("X-Real-Ip")
		remoteIP = firstNonEmpty(remoteIP, xff, xri)
		if xff != "" || xri != "" {
			additionalInfo += "forwarded"
		}
		log.Debugf("X-Forwarded-For: %s, X-Real-Ip: %s", xff, xri)
		if len(additionalInfo) > 0 {
			additionalInfo = fmt.Sprintf("(%s)", additionalInfo)
		}
	}
	log.Infof("Access %s at %s%s for %s %s", name, c.BaseURL(), c.OriginalURL(), remoteIP, additionalInfo)
}

func parseTemplates(funcMap template.FuncMap) (*template.Template, *template.Template, *textTemplate.Template, error) {
	indexTemplate, err := template.New("index").Funcs(funcMap).Parse(string(indexHtml))
	if err != nil {
		return nil, nil, nil, err
	}
	detailTemplate, err := template.New("detail").Funcs(funcMap).Parse(string(detailHtml))
	if err != nil {
		return nil, nil, nil, err
	}
	flagsTemplate, err := textTemplate.New("flags").Parse(string(flagsCss))
	if err != nil {
		return nil, nil, nil, err
	}

	if _, err := indexTemplate.New("jailCard").Parse(string(jailCardHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := indexTemplate.New("banned").Parse(string(bannedHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := indexTemplate.New("head").Parse(string(headHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := indexTemplate.New("header").Parse(string(headerHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := indexTemplate.New("chart").Parse(string(chartHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("head").Parse(string(headHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("header").Parse(string(headerHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("jailCard").Parse(string(jailCardHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("jailDetail").Parse(string(jailDetailHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("banned").Parse(string(bannedHtml)); err != nil {
		return nil, nil, nil, err
	}
	if _, err := detailTemplate.New("chart").Parse(string(chartHtml)); err != nil {
		return nil, nil, nil, err
	}
	return indexTemplate, detailTemplate, flagsTemplate, nil
}

// flagsStylesheetURL returns the flags stylesheet URL for the given country codes,
// or an empty URL when there are none, so no stylesheet link is rendered.
func flagsStylesheetURL(countryCodes []string) template.URL {
	if len(countryCodes) == 0 {
		return ""
	}
	return template.URL("flags.css?c=" + strings.Join(countryCodes, ","))
}
