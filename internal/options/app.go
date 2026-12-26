// Package options provides configuration parsing and environment variable handling
// for the LDAP Manager application.
package options

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog"
)

// Opts holds all configuration options for the LDAP Manager application.
// It includes LDAP connection settings, session management, connection pooling, and logging configuration.
type Opts struct {
	LogLevel zerolog.Level

	LDAP             ldap.Config
	ReadonlyUser     string
	ReadonlyPassword string
	ReadOnlyMode     bool // Disables directory writes throughout the web app.
	DisableExport    bool // Removes the export of the list pages and its routes.
	ExportMaxEntries int  // Refuses an export of more entries; 0 means no cap.

	// AdminGroupDN gates the password-expiry roster. A viewer is treated as an
	// admin when they are a member of this group OR carry AD's adminCount=1.
	// Empty means only adminCount counts, which is AD-only — set this to grant
	// admin on OpenLDAP, where adminCount does not exist. The check reads the
	// service account's cache: without ReadonlyUser nobody is an admin.
	AdminGroupDN string

	// UnlockGroupDN narrows who may unlock a locked account to the members of
	// this group. Empty means the directory alone decides, as for every other
	// write. It is separate from AdminGroupDN on purpose.
	UnlockGroupDN string

	// AllowedUsers and AllowedGroupDNs restrict who may use the application:
	// a user is admitted when either list names them. Both empty means every
	// user the directory authenticates. LDAP permissions are unaffected.
	AllowedUsers    []string
	AllowedGroupDNs []string

	// Anonymous configures the pages that need no sign-in.
	Anonymous AnonymousBrowsing

	PersistSessions bool
	SessionPath     string
	SessionDuration time.Duration

	// PinnedPath is the filesystem path of the bbolt file backing the
	// per-user pinned-items store (spec §6.5). Empty string enables
	// automatic placement: "<SessionPath>.pinned" when PersistSessions
	// is true, otherwise "pinned.bbolt" in the process cwd. Set
	// explicitly (--pinned-path / PINNED_PATH) when the cwd is
	// read-only or a different mount point is needed; set to "none" /
	// "disabled" to skip opening the store entirely (pin UI hides,
	// pinning becomes a no-op).
	PinnedPath string

	// DirectoryViewsFile is the YAML file that defines the extra navigation
	// entries of the directory browser (--directory-views-file /
	// LDAP_DIRECTORY_VIEWS_FILE). Empty means none: the navigation stays as it
	// is. The file is read once at startup, and an invalid file stops the start.
	DirectoryViewsFile string

	// Cookie security settings
	CookieSecure bool

	// TrustedProxies lists the peers whose X-Forwarded-* headers the app
	// believes, as IP addresses or CIDR ranges. Two things depend on it:
	// the scheme the app reports for itself (X-Forwarded-Proto), which the
	// CSRF middleware compares against the browser's Origin, and the client
	// IP the login rate limiter and the limit of the guest pages count
	// against: the last address in X-Forwarded-For that is not in the list.
	//
	// The list therefore names every proxy between the clients and the app,
	// and no client: trusting a peer lets it name its own client IP. The
	// default covers loopback and the Docker bridge network, which is where a
	// sidecar terminator sits; a proxy on another network (a Kubernetes pod
	// range, an external load balancer) has to be named explicitly.
	TrustedProxies []string

	// TLS settings for LDAPS connections. Zero values keep the crypto/tls
	// defaults; see LDAPTLSConfig.
	TLSSkipVerify bool
	// TLSMinVersion and TLSMaxVersion are crypto/tls version constants, or 0
	// when not configured.
	TLSMinVersion uint16
	TLSMaxVersion uint16
	// TLSCipherSuites lists the TLS 1.0–1.2 cipher suites the client offers.
	// Empty means the crypto/tls default list.
	TLSCipherSuites []uint16
	// TLSCAFile is a PEM file whose certificates extend the system trust store.
	TLSCAFile string
	// TLSServerName overrides the host name used for SNI and certificate
	// verification. Empty means the host from LDAP_SERVER.
	TLSServerName string

	// LDAP Connection Pool settings. They configure the pool of the service
	// account client only; see LDAPPoolConfig.
	PoolMaxConnections int
	PoolMinConnections int
	PoolMaxIdleTime    time.Duration
	// PoolMaxLifetime is accepted and has no effect: simple-ldap-go's pool
	// keeps no connection age and closes connections only when they idle
	// past PoolMaxIdleTime or fail a health check. The option stays so a
	// deployment that sets it keeps starting; NewApp warns when it is set.
	PoolMaxLifetime         time.Duration
	PoolHealthCheckInterval time.Duration
	PoolConnectionTimeout   time.Duration
	PoolAcquireTimeout      time.Duration

	// UIBrand selects the look of the web UI: "default" (the stock look)
	// or "lufox" (the Lufox Digital preset). Set by --ui-brand / UI_BRAND.
	UIBrand string
}

// UI brands accepted by --ui-brand / UI_BRAND.
const (
	UIBrandDefault = "default"
	UIBrandLufox   = "lufox"
)

// parseUIBrand accepts the brand names case-insensitively, with "" as the
// default, and rejects anything else so a typo fails at startup instead of
// silently showing the stock look.
func parseUIBrand(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", UIBrandDefault:
		return UIBrandDefault, nil
	case UIBrandLufox:
		return UIBrandLufox, nil
	default:
		return "", ValidationError{Field: "ui-brand", Message: "must be \"default\" or \"lufox\", got \"" + raw + "\""}
	}
}

// ValidationError represents a configuration validation error.
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("configuration error for %s: %s", e.Field, e.Message)
}

// validateRequired checks if a required value is provided.
// validateRequiredFields checks the options Parse requires: the server and
// the base DN, and the session path when sessions are persisted.
// readonly-user and readonly-password are optional. When not configured,
// the app uses per-user LDAP credentials and the background cache is
// disabled.
func validateRequiredFields(server, baseDN *string, persistSessions bool, sessionPath *string) error {
	if err := validateRequired("ldap-server", server); err != nil {
		return err
	}
	if err := validateRequired("base-dn", baseDN); err != nil {
		return err
	}
	if persistSessions {
		return validateRequired("session-path", sessionPath)
	}

	return nil
}

func validateRequired(name string, value *string) error {
	if *value == "" {
		return ValidationError{Field: name, Message: "this option is required"}
	}

	return nil
}

// DefaultPoolMaxLifetime is the value PoolMaxLifetime takes when it is not
// configured. NewApp compares against it to warn only when an operator set
// the option, which has no effect.
const DefaultPoolMaxLifetime = time.Hour

// LDAPPoolConfig returns the connection pool configuration for the service
// account client, or nil when there is no service account and therefore no
// long-lived client to pool.
//
// It starts from simple-ldap-go's DefaultPoolConfig rather than a struct
// literal. The library fills zero durations with its defaults but not
// EnableSelfHealing or the two leak thresholds: a literal would leave leak
// detection off without saying so. The six settings this application
// exposes are then applied on top. PoolMaxLifetime has no counterpart in the
// library and is not mapped.
//
// Only the service account client gets this pool. The per-request clients
// built from a logged-in user's credentials use Opts.LDAP, which carries no
// pool: a pool there would warm MinConnections connections for every request.
func (o *Opts) LDAPPoolConfig() *ldap.PoolConfig {
	if o.ReadonlyUser == "" || o.ReadonlyPassword == "" {
		return nil
	}

	pool := ldap.DefaultPoolConfig()
	pool.MaxConnections = o.PoolMaxConnections
	pool.MinConnections = o.PoolMinConnections
	pool.MaxIdleTime = o.PoolMaxIdleTime
	pool.HealthCheckInterval = o.PoolHealthCheckInterval
	pool.ConnectionTimeout = o.PoolConnectionTimeout
	pool.GetTimeout = o.PoolAcquireTimeout

	return pool
}

// trustedProxiesFlag names the --trusted-proxies flag; validation errors carry
// it as their field.
const trustedProxiesFlag = "trusted-proxies"

// DefaultTrustedProxies is the trust list used when none is configured:
// loopback plus the Docker bridge range, which is where a sidecar TLS
// terminator sits.
var DefaultTrustedProxies = []string{"127.0.0.0/8", "::1/128", "172.16.0.0/12"}

// errIPv4Mapped refuses an IPv4-mapped entry and names the plain form to
// write instead, because the mapped spelling either widens the list far past
// what was intended or matches nothing at all.
func errIPv4Mapped(entry, plain string) error {
	return ValidationError{
		Field: trustedProxiesFlag,
		Message: fmt.Sprintf(
			"%q is an IPv4-mapped IPv6 entry, which does not mean what it looks like; write %q instead",
			entry, plain),
	}
}

// unmapPrefix renders an IPv4-mapped prefix in its plain IPv4 form, so the
// error can name the entry the operator should have written. A prefix shorter
// than /96 cuts into the mapping and has no IPv4 equivalent; it is reported
// as the whole-IPv4 wildcard, which is what such an entry gestures at.
func unmapPrefix(prefix netip.Prefix) string {
	const mappedPrefixBits = 96

	if prefix.Bits() < mappedPrefixBits {
		return "0.0.0.0/0"
	}

	return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-mappedPrefixBits).Masked().String()
}

// parseTrustedProxies splits a comma-separated list of IP addresses and CIDR
// ranges and rejects any entry that is neither. An empty list is refused
// rather than treated as "trust nothing": an empty value in a deployment is
// far more likely to be a mistyped variable than an intent, and the failure it
// causes — the app reading its own scheme as plain HTTP behind a terminator —
// surfaces as a CSRF error nowhere near the cause.
func parseTrustedProxies(raw string) ([]string, error) {
	entries := strings.Split(raw, ",")
	proxies := make([]string, 0, len(entries))

	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}

		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			addr, addrErr := netip.ParseAddr(trimmed)
			if addrErr != nil {
				return nil, ValidationError{
					Field:   trustedProxiesFlag,
					Message: fmt.Sprintf("%q is neither an IP address nor a CIDR range", trimmed),
				}
			}

			if addr.Is4In6() {
				return nil, errIPv4Mapped(trimmed, addr.Unmap().String())
			}

			proxies = append(proxies, trimmed)

			continue
		}

		// An IPv4-mapped prefix is never what the operator means. Fiber parses
		// the list with net.ParseCIDR, which folds a mapped prefix of /96 or
		// longer into its IPv4 form — so "::ffff:0:0/96" silently becomes
		// 0.0.0.0/0 and trusts every IPv4 peer on the internet, which is the
		// opposite of a narrow list. Shorter than /96 the prefix cuts into the
		// mapping itself and matches no IPv4 peer at all. Both cases are
		// refused in favour of the plain IPv4 form.
		if prefix.Addr().Is4In6() {
			return nil, errIPv4Mapped(trimmed, unmapPrefix(prefix))
		}

		proxies = append(proxies, trimmed)
	}

	if len(proxies) == 0 {
		return nil, ValidationError{
			Field:   trustedProxiesFlag,
			Message: "the list is empty; name at least one IP address or CIDR range",
		}
	}

	return proxies, nil
}

func envStringOrDefault(name, d string) string {
	if v, exists := os.LookupEnv(name); exists && v != "" {
		return v
	}

	return d
}

func envDurationOrDefault(name string, d time.Duration) (time.Duration, error) {
	raw := envStringOrDefault(name, d.String())

	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, ValidationError{
			Field:   name,
			Message: fmt.Sprintf("could not parse %q as duration: %v", raw, err),
		}
	}

	return v, nil
}

func envLogLevelOrDefault(name string, d zerolog.Level) (string, error) {
	raw := envStringOrDefault(name, d.String())

	if _, err := zerolog.ParseLevel(raw); err != nil {
		return "", ValidationError{
			Field:   name,
			Message: fmt.Sprintf("could not parse %q as log level: %v", raw, err),
		}
	}

	return raw, nil
}

func envBoolOrDefault(name string, d bool) (bool, error) {
	raw := envStringOrDefault(name, strconv.FormatBool(d))

	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, ValidationError{
			Field:   name,
			Message: fmt.Sprintf("could not parse %q as bool: %v", raw, err),
		}
	}

	return v, nil
}

func envIntOrDefault(name string, d int) (int, error) {
	raw := envStringOrDefault(name, strconv.Itoa(d))

	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, ValidationError{
			Field:   name,
			Message: fmt.Sprintf("could not parse %q as int: %v", raw, err),
		}
	}

	return v, nil
}

// loadEnvFiles sets the variables of each file that the environment does not
// have yet, so the first file with a variable wins. A missing file is skipped.
// Any other error stops the start: the file can hold a restriction, such as
// LDAP_ALLOWED_USERS, that would silently not apply. A syntax error is reported
// without the text of the parser, which quotes the file and so its passwords.
func loadEnvFiles(names ...string) error {
	for _, name := range names {
		// Lstat does not follow a link, so a link to a missing file is no missing file.
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			continue
		}

		err := godotenv.Load(name)
		if err == nil {
			continue
		}

		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return fmt.Errorf("could not load %s: %w", name, err)
		}

		return fmt.Errorf("could not load %s: a line is not in the form KEY=VALUE, or a quote is not closed", name)
	}

	return nil
}

// Parse parses command line flags and environment variables to build application configuration.
// It loads from .env files, parses flags, and validates required settings.
// Returns an error if any configuration is invalid or missing required values.
func Parse() (*Opts, error) {
	if err := loadEnvFiles(".env.local", ".env"); err != nil {
		return nil, err
	}

	// Parse environment variables with error handling
	logLevelStr, err := envLogLevelOrDefault("LOG_LEVEL", zerolog.InfoLevel)
	if err != nil {
		return nil, err
	}

	isActiveDirectory, err := envBoolOrDefault("LDAP_IS_AD", false)
	if err != nil {
		return nil, err
	}
	readOnlyMode, err := envBoolOrDefault("LDAP_READ_ONLY_MODE", false)
	if err != nil {
		return nil, err
	}
	disableExport, err := envBoolOrDefault("DISABLE_EXPORT", false)
	if err != nil {
		return nil, err
	}
	exportMaxEntries, err := envIntOrDefault("EXPORT_MAX_ENTRIES", 0)
	if err != nil {
		return nil, err
	}

	anonymousFlags, err := registerAnonymousFlags()
	if err != nil {
		return nil, err
	}

	persistSessions, err := envBoolOrDefault("PERSIST_SESSIONS", false)
	if err != nil {
		return nil, err
	}

	sessionDuration, err := envDurationOrDefault("SESSION_DURATION", 30*time.Minute)
	if err != nil {
		return nil, err
	}

	cookieSecure, err := envBoolOrDefault("COOKIE_SECURE", true)
	if err != nil {
		return nil, err
	}

	tlsSkipVerify, err := envBoolOrDefault("LDAP_TLS_SKIP_VERIFY", false)
	if err != nil {
		return nil, err
	}

	poolMaxConnections, err := envIntOrDefault("LDAP_POOL_MAX_CONNECTIONS", 10)
	if err != nil {
		return nil, err
	}

	poolMinConnections, err := envIntOrDefault("LDAP_POOL_MIN_CONNECTIONS", 2)
	if err != nil {
		return nil, err
	}

	poolMaxIdleTime, err := envDurationOrDefault("LDAP_POOL_MAX_IDLE_TIME", 15*time.Minute)
	if err != nil {
		return nil, err
	}

	poolMaxLifetime, err := envDurationOrDefault("LDAP_POOL_MAX_LIFETIME", DefaultPoolMaxLifetime)
	if err != nil {
		return nil, err
	}

	poolHealthCheckInterval, err := envDurationOrDefault("LDAP_POOL_HEALTH_CHECK_INTERVAL", 30*time.Second)
	if err != nil {
		return nil, err
	}

	poolConnectionTimeout, err := envDurationOrDefault("LDAP_POOL_CONNECTION_TIMEOUT", 30*time.Second)
	if err != nil {
		return nil, err
	}

	poolAcquireTimeout, err := envDurationOrDefault("LDAP_POOL_ACQUIRE_TIMEOUT", 10*time.Second)
	if err != nil {
		return nil, err
	}

	var (
		fLogLevel = flag.String("log-level", logLevelStr,
			"Log level. Valid values are: trace, debug, info, warn, error, fatal, panic.")

		fLdapServer = flag.String("ldap-server", envStringOrDefault("LDAP_SERVER", ""),
			"LDAP server URI, has to begin with `ldap://` or `ldaps://`. "+
				"If this is an ActiveDirectory server, this *has* to be `ldaps://`.")
		fIsActiveDirectory = flag.Bool("active-directory", isActiveDirectory,
			"Mark the LDAP server as ActiveDirectory.")
		fBaseDN       = flag.String("base-dn", envStringOrDefault("LDAP_BASE_DN", ""), "Base DN of your LDAP directory.")
		fReadonlyUser = flag.String("readonly-user", envStringOrDefault("LDAP_READONLY_USER", ""),
			"User that can read all users in your LDAP directory.")
		fReadonlyPassword = flag.String("readonly-password", envStringOrDefault("LDAP_READONLY_PASSWORD", ""),
			"Password for the readonly user.")
		fReadOnlyMode  = flag.Bool("read-only-mode", readOnlyMode, "Disable all LDAP write operations in the web app.")
		fDisableExport = flag.Bool("disable-export", disableExport,
			"Turn off the export of the user, group and computer lists.")
		fExportMaxEntries = flag.Int("export-max-entries", exportMaxEntries,
			"Refuse an export of more entries than this. 0 means no cap.")
		fAdminGroup = flag.String("admin-group", envStringOrDefault("LDAP_ADMIN_GROUP", ""),
			"DN of the group whose members may view the password-expiry roster. "+
				"Members of this group, or accounts with AD adminCount=1, are admins. "+
				"Required to grant access on OpenLDAP, which has no adminCount. "+
				"The check needs the service account (--readonly-user and --readonly-password): "+
				"without one, nobody is an admin.")

		fUnlockGroup = flag.String("unlock-group", envStringOrDefault("LDAP_UNLOCK_GROUP", ""),
			"DN of the group whose members may unlock locked accounts. Empty means the directory alone "+
				"decides. If set and the membership cannot be checked, the unlock is refused.")

		fAllowedUsers = flag.String(allowedUsersFlag, envStringOrDefault("LDAP_ALLOWED_USERS", ""),
			"Comma-separated usernames that may sign in. Combined with --allowed-groups as OR. "+
				"Both empty means every user of the directory may.")
		fAllowedGroups = flag.String(allowedGroupsFlag, envStringOrDefault("LDAP_ALLOWED_GROUPS", ""),
			"Semicolon-separated DNs of groups whose direct members may sign in. Combined with --allowed-users as OR. "+
				"If the membership cannot be checked, the sign-in is refused.")

		fPersistSessions = flag.Bool("persist-sessions", persistSessions,
			"Whether or not to persist sessions into a Bolt database. Useful for development.")
		fSessionPath = flag.String("session-path", envStringOrDefault("SESSION_PATH", "db.bbolt"),
			"Path to the session database file. (Only required when --persist-sessions is set)")
		fSessionDuration = flag.Duration("session-duration", sessionDuration,
			"Duration of the session. (Only required when --persist-sessions is set)")
		fPinnedPath = flag.String("pinned-path", envStringOrDefault("PINNED_PATH", ""),
			"Filesystem path of the bbolt file for the per-user pinned-items store. "+
				"Empty enables auto-placement (<session-path>.pinned when --persist-sessions, "+
				"otherwise 'pinned.bbolt' in cwd). Set to 'none' to disable pinning entirely "+
				"(useful on read-only filesystems).")

		fDirectoryViewsFile = flag.String("directory-views-file", envStringOrDefault("LDAP_DIRECTORY_VIEWS_FILE", ""),
			"Path of a YAML file that defines extra navigation entries of the directory browser "+
				"(id, label, icon, base_dn, filter, columns). Empty means none. "+
				"An invalid file stops the start.")

		// Cookie security configuration
		fCookieSecure = flag.Bool("cookie-secure", cookieSecure,
			"Require HTTPS for session and CSRF cookies. "+
				"Set to false only for HTTP-only environments. Defaults to true for security.")

		fTrustedProxies = flag.String(trustedProxiesFlag,
			envStringOrDefault("TRUSTED_PROXIES", strings.Join(DefaultTrustedProxies, ",")),
			"Comma-separated IP addresses or CIDR ranges whose X-Forwarded-* headers are believed. "+
				"Name the TLS terminator in front of the app; a proxy outside this list leaves the app "+
				"reading its own scheme as plain HTTP, which fails CSRF origin checks. The list also "+
				"decides which address of X-Forwarded-For the login rate limiter and the limit of the guest pages "+
				"count: the last one that is not in the list. Name every proxy in front of the app and no client: a client in the list "+
				"chooses the address it is counted under. The default range 172.16.0.0/12 holds Docker networks "+
				"and their gateways; name the address of the proxy if clients come from there.")

		// TLS configuration
		fTLSSkipVerify = flag.Bool("tls-skip-verify", tlsSkipVerify,
			"Skip TLS certificate verification. Use only for development with self-signed certificates.")
		fTLSMinVersion = flag.String("tls-min-version", envStringOrDefault("LDAP_TLS_MIN_VERSION", ""),
			"Minimum TLS version for LDAPS: 1.0, 1.1, 1.2 or 1.3. Empty means 1.2.")
		fTLSMaxVersion = flag.String("tls-max-version", envStringOrDefault("LDAP_TLS_MAX_VERSION", ""),
			"Maximum TLS version for LDAPS: 1.0, 1.1, 1.2 or 1.3. Empty means the highest supported.")
		fTLSCipherSuites = flag.String("tls-cipher-suites", envStringOrDefault("LDAP_TLS_CIPHER_SUITES", ""),
			"Comma-separated TLS 1.0-1.2 cipher suites for LDAPS, by IANA name "+
				"(e.g. TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384). Empty means the Go defaults. "+
				"Suites Go considers insecure, such as TLS_RSA_WITH_AES_256_GCM_SHA384, are accepted with a startup warning.")
		fTLSCAFile = flag.String("tls-ca-file", envStringOrDefault("LDAP_TLS_CA_FILE", ""),
			"PEM file with CA certificates that are trusted for LDAPS in addition to the system trust store.")
		fTLSServerName = flag.String("tls-server-name", envStringOrDefault("LDAP_TLS_SERVER_NAME", ""),
			"Host name for SNI and LDAPS certificate verification. Empty means the host from --ldap-server.")

		// LDAP Connection Pool configuration
		fPoolMaxConnections = flag.Int("pool-max-connections", poolMaxConnections,
			"Maximum number of connections in the LDAP connection pool.")
		fPoolMinConnections = flag.Int("pool-min-connections", poolMinConnections,
			"Minimum number of connections to maintain in the LDAP connection pool.")
		fPoolMaxIdleTime = flag.Duration("pool-max-idle-time", poolMaxIdleTime,
			"Maximum time a connection can be idle in the pool before being closed.")
		fPoolMaxLifetime = flag.Duration("pool-max-lifetime", poolMaxLifetime,
			"Accepted for compatibility and has no effect: the LDAP connection pool keeps no "+
				"connection age. Connections close after --pool-max-idle-time or a failed health check.")
		fPoolHealthCheckInterval = flag.Duration("pool-health-check-interval", poolHealthCheckInterval,
			"Interval for connection health checks in the pool.")
		fPoolConnectionTimeout = flag.Duration("pool-connection-timeout", poolConnectionTimeout,
			"Timeout for establishing new LDAP server connections (TCP + TLS).")
		fPoolAcquireTimeout = flag.Duration("pool-acquire-timeout", poolAcquireTimeout,
			"Timeout for acquiring a connection from the pool.")

		fUIBrand = flag.String("ui-brand", envStringOrDefault("UI_BRAND", UIBrandDefault),
			"Look of the web UI: default, or lufox for the Lufox Digital preset "+
				"(Lufox colours, fonts, logo, icons and legal footer).")
	)

	if !flag.Parsed() {
		flag.Parse()
	}

	logLevel, err := zerolog.ParseLevel(*fLogLevel)
	if err != nil {
		return nil, ValidationError{Field: "log-level", Message: err.Error()}
	}

	if *fExportMaxEntries < 0 {
		return nil, ValidationError{Field: "export-max-entries", Message: "must be 0 (no cap) or more"}
	}

	if err := validateRequiredFields(fLdapServer, fBaseDN, *fPersistSessions, fSessionPath); err != nil {
		return nil, err
	}

	trustedProxies, err := parseTrustedProxies(*fTrustedProxies)
	if err != nil {
		return nil, err
	}

	allowedUsers, allowedGroups, err := parseLoginRestriction(*fAllowedUsers, *fAllowedGroups)
	if err != nil {
		return nil, err
	}

	anonymous, err := anonymousFlags.scope(*fBaseDN, len(allowedUsers)+len(allowedGroups) > 0)
	if err != nil {
		return nil, err
	}

	uiBrand, err := parseUIBrand(*fUIBrand)
	if err != nil {
		return nil, err
	}

	tlsMinVersion, err := parseTLSVersion("tls-min-version", *fTLSMinVersion)
	if err != nil {
		return nil, err
	}
	tlsMaxVersion, err := parseTLSVersion("tls-max-version", *fTLSMaxVersion)
	if err != nil {
		return nil, err
	}
	tlsCipherSuites, err := parseTLSCipherSuites("tls-cipher-suites", *fTLSCipherSuites)
	if err != nil {
		return nil, err
	}
	if err := validateTLSVersionRange(tlsMinVersion, tlsMaxVersion, tlsCipherSuites); err != nil {
		return nil, err
	}

	ldapConfig := ldap.Config{
		Server:            *fLdapServer,
		BaseDN:            *fBaseDN,
		IsActiveDirectory: *fIsActiveDirectory,

		// simple-ldap-go up to v1.17.0 set EnableOptimizations itself, so its
		// cache and its performance monitor were on whatever we passed. From the
		// next release the flags are honoured, and a client that asks for nothing
		// gets nothing (netresearch/simple-ldap-go#243).
		//
		// We ask for the monitor: /debug/pool-stats serves GetPoolStats(), which
		// returns an empty PerformanceStats without it — the endpoint would answer
		// zeros indistinguishable from an idle server.
		EnableMetrics: true,
		// We do not ask for the library's cache. internal/ldap_cache is our cache
		// of users, groups and computers; the library's would sit underneath it
		// caching the same lookups a second time, for another 1000 entries and up
		// to 64 MB. Set EnableCache here if that changes.
	}

	return &Opts{
		LogLevel: logLevel,

		LDAP:             ldapConfig,
		ReadonlyUser:     *fReadonlyUser,
		ReadonlyPassword: *fReadonlyPassword,
		ReadOnlyMode:     *fReadOnlyMode,
		DisableExport:    *fDisableExport,
		ExportMaxEntries: *fExportMaxEntries,
		AdminGroupDN:     *fAdminGroup,
		UnlockGroupDN:    *fUnlockGroup,
		AllowedUsers:     allowedUsers,
		AllowedGroupDNs:  allowedGroups,
		Anonymous:        anonymous,

		PersistSessions: *fPersistSessions,
		SessionPath:     *fSessionPath,
		SessionDuration: *fSessionDuration,
		PinnedPath:      *fPinnedPath,

		DirectoryViewsFile: *fDirectoryViewsFile,

		CookieSecure:   *fCookieSecure,
		TrustedProxies: trustedProxies,
		TLSSkipVerify:  *fTLSSkipVerify,

		TLSMinVersion:   tlsMinVersion,
		TLSMaxVersion:   tlsMaxVersion,
		TLSCipherSuites: tlsCipherSuites,
		TLSCAFile:       strings.TrimSpace(*fTLSCAFile),
		TLSServerName:   strings.TrimSpace(*fTLSServerName),

		PoolMaxConnections:      *fPoolMaxConnections,
		PoolMinConnections:      *fPoolMinConnections,
		PoolMaxIdleTime:         *fPoolMaxIdleTime,
		PoolMaxLifetime:         *fPoolMaxLifetime,
		PoolHealthCheckInterval: *fPoolHealthCheckInterval,
		PoolConnectionTimeout:   *fPoolConnectionTimeout,
		PoolAcquireTimeout:      *fPoolAcquireTimeout,

		UIBrand: uiBrand,
	}, nil
}
