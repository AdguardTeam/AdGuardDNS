package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/validate"
	yaml "go.yaml.in/yaml/v4"
)

// configuration represents the on-disk configuration of AdGuard DNS.  The order
// of the fields defines their dependencies hierarchy and should not be altered.
type configuration struct {
	// RateLimit is the rate limiting configuration.
	RateLimit *rateLimitConfig `yaml:"ratelimit"`

	// Cache is the DNS cache configuration.
	Cache *cacheConfig `yaml:"cache"`

	// Upstream is the configuration of upstream servers for the DNS servers.
	Upstream *upstreamConfig `yaml:"upstream"`

	// DNSDB is the configuration of DNSDB buffer.
	DNSDB *dnsDBConfig `yaml:"dnsdb"`

	// DNSDB is the configuration of common DNS settings.
	DNS *dnsConfig `yaml:"dns"`

	// Backend is the AdGuard HTTP backend service configuration.  See the
	// environments type for more backend parameters.
	Backend *backendConfig `yaml:"backend"`

	// QueryLog is the additional query log configuration.  See the environments
	// type for more query log parameters.
	QueryLog *queryLogConfig `yaml:"query_log"`

	// GeoIP is the additional GeoIP database configuration.  See the
	// environments type for more GeoIP database parameters.
	GeoIP *geoIPConfig `yaml:"geoip"`

	// Check is the configuration for the DNS server checker.
	Check *checkConfig `yaml:"check"`

	// TLS is the configuration of TLS certificates.
	TLS *tlsConfig `yaml:"tls"`

	// Web is the configuration for the DNS-over-HTTP server.
	Web *webConfig `yaml:"web"`

	// SafeBrowsing is the AdGuard general safe browsing filter configuration.
	SafeBrowsing *safeBrowsingConfig `yaml:"safe_browsing"`

	// AdultBlocking is the AdGuard adult content blocking filter configuration.
	AdultBlocking *safeBrowsingConfig `yaml:"adult_blocking"`

	// Filters contains the configuration for the filter lists and filtering
	// storage to be used.  They are used by filtering groups below.
	Filters *filtersConfig `yaml:"filters"`

	// ConnectivityCheck is the connectivity check configuration.
	ConnectivityCheck *connCheckConfig `yaml:"connectivity_check"`

	// InterfaceListeners is the configuration for the network interface
	// listeners and their common parameters.
	InterfaceListeners *interfaceListenersConfig `yaml:"interface_listeners"`

	// Network is the configuration for network listeners.
	Network *network `yaml:"network"`

	// Access is the configuration of the service managing access control.
	Access *accessConfig `yaml:"access"`

	// AdditionalMetricsInfo is extra information, which is exposed by metrics.
	AdditionalMetricsInfo additionalInfo `yaml:"additional_metrics_info"`

	// FilteringGroups are the predefined filtering configurations that are used
	// for different server groups.
	FilteringGroups filteringGroups `yaml:"filtering_groups"`

	// ServerGroups are the DNS server groups.
	ServerGroups serverGroups `yaml:"server_groups"`
}

// type check
var _ validate.Interface = (*configuration)(nil)

// Validate implements the [validate.Interface] interface for *configuration.
func (c *configuration) Validate() (err error) {
	if c == nil {
		return errors.ErrNoValue
	}

	tlsConfValidator := &tlsConfigValidator{
		state:   tlsStateDisabled,
		tlsConf: c.TLS,
	}

	// Keep this in the same order as the fields in the config.
	validators := container.KeyValues[string, validate.Interface]{{
		Key:   "upstream",
		Value: c.Upstream,
	}, {
		Key:   "cache",
		Value: c.Cache,
	}, {
		Key:   "dnsdb",
		Value: c.DNSDB,
	}, {
		Key:   "dns",
		Value: c.DNS,
	}, {
		Key:   "backend",
		Value: c.Backend,
	}, {
		Key:   "query_log",
		Value: c.QueryLog,
	}, {
		Key:   "geoip",
		Value: c.GeoIP,
	}, {
		Key:   "check",
		Value: c.Check,
	}, {
		Key:   "tls",
		Value: tlsConfValidator,
	}, {
		Key: "web",
		Value: validatorWithTLS{
			validator: c.Web,
			tlsState:  &tlsConfValidator.state,
			tlsConf:   c.TLS,
		},
	}, {
		Key:   "filtering_groups",
		Value: c.FilteringGroups,
	}, {
		Key: "server_groups",
		Value: validatorWithTLS{
			validator: c.ServerGroups,
			tlsState:  &tlsConfValidator.state,
			tlsConf:   c.TLS,
		},
	}, {
		Key:   "connectivity_check",
		Value: c.ConnectivityCheck,
	}, {
		Key:   "interface_listeners",
		Value: c.InterfaceListeners,
	}, {
		Key:   "network",
		Value: c.Network,
	}, {
		Key:   "access",
		Value: c.Access,
	}, {
		Key:   "additional_metrics_info",
		Value: c.AdditionalMetricsInfo,
	}}

	var errs []error
	for _, kv := range validators {
		errs = validate.Append(errs, kv.Key, kv.Value)
	}

	return errors.Join(errs...)
}

// isProfilesEnabled returns true if there is at least one server group with
// profiles enabled.  c must be valid.
func (c *configuration) isProfilesEnabled() (ok bool) {
	for _, s := range c.ServerGroups {
		if s.ProfilesEnabled {
			return true
		}
	}

	return false
}

// validateWithEnvs validates the configuration taking into account the
// environment settings.  envs must be valid.
func (c *configuration) validateWithEnvs(envs *environment) (err error) {
	var errs []error

	errs = append(errs, c.validateFilteringWithEnvs(envs))
	errs = append(errs, c.validateRatelimitWithEnvs(envs))

	return errors.Join(errs...)
}

// validateFilteringWithEnvs validates the filtering configuration taking into
// account the environment settings.  envs must be valid.
func (c *configuration) validateFilteringWithEnvs(envs *environment) (err error) {
	defer func() { err = errors.Annotate(err, "filtering: %w") }()

	if !envs.FilteringEnabled {
		return nil
	}

	var errs []error

	errs = validate.Append(errs, "filters", c.Filters)
	errs = validate.Append(errs, "safe_browsing", c.SafeBrowsing)
	errs = validate.Append(errs, "adult_blocking", c.AdultBlocking)

	return errors.Join(errs...)
}

// checkFilteringConf checks the provided filtering configuration and the
// related envs.  Logs warnings for any potential misconfigurations.  l and c
// must not be nil, envs must be valid.
func checkFilteringConf(ctx context.Context, l *slog.Logger, c *configuration, envs *environment) {
	if envs.FilteringEnabled {
		return
	}

	checkFilteringEnvs(ctx, l, envs)
	checkFilteringGroups(ctx, l, c.FilteringGroups)
}

// checkFilteringEnvs checks the filtering environment variables while filtering
// is disabled and logs warnings for any potential misconfigurations.  l and
// envs must not be nil.
func checkFilteringEnvs(ctx context.Context, l *slog.Logger, envs *environment) {
	if envs.RuleStatURL != nil {
		l.WarnContext(
			ctx,
			"filtering is disabled but environment variable is enabled",
			"env", "RULESTAT_URL",
		)
	}

	validators := container.KeyValues[string, strictBool]{{
		Key:   "ADULT_BLOCKING_ENABLED",
		Value: envs.AdultBlockingEnabled,
	}, {
		Key:   "BLOCKED_SERVICE_ENABLED",
		Value: envs.BlockedServiceEnabled,
	}, {
		Key:   "CATEGORY_FILTER_ENABLED",
		Value: envs.CategoryFilterEnabled,
	}, {
		Key:   "GENERAL_SAFE_SEARCH_ENABLED",
		Value: envs.GeneralSafeSearchEnabled,
	}, {
		Key:   "HOMOGLYPH_ENABLED",
		Value: envs.HomoglyphEnabled,
	}, {
		Key:   "NEW_REG_DOMAINS_ENABLED",
		Value: envs.NewRegDomainsEnabled,
	}, {
		Key:   "SAFE_BROWSING_ENABLED",
		Value: envs.SafeBrowsingEnabled,
	}, {
		Key:   "TYPOSQUATTING_ENABLED",
		Value: envs.TyposquattingEnabled,
	}, {
		Key:   "YOUTUBE_SAFE_SEARCH_ENABLED",
		Value: envs.YoutubeSafeSearchEnabled,
	}}

	for _, v := range validators {
		if !v.Value {
			continue
		}

		l.WarnContext(
			ctx,
			"filtering is disabled but environment variable is enabled",
			"env", v.Key,
		)
	}
}

// checkFilteringGroups checks the filtering groups configuration while
// filtering is disabled and logs warnings for any potential misconfigurations.
// l must not be nil.
func checkFilteringGroups(ctx context.Context, l *slog.Logger, fltGrps filteringGroups) {
	for i, g := range fltGrps {
		if g.Parental.Enabled {
			l.WarnContext(
				ctx,
				"filtering is disabled but filtering group parental is enabled",
				"index", i,
				"id", g.ID,
			)
		}

		if g.SafeBrowsing.Enabled {
			l.WarnContext(
				ctx,
				"filtering is disabled but filtering group safe browsing is enabled",
				"index", i,
				"id", g.ID,
			)
		}

		if g.RuleLists.Enabled {
			l.WarnContext(
				ctx,
				"filtering is disabled but filtering group rule lists are enabled",
				"index", i,
				"id", g.ID,
			)
		}
	}
}

// validateRatelimitWithEnvs validates the rate limit configuration taking into
// account the environment settings.  envs must be valid.
func (c *configuration) validateRatelimitWithEnvs(envs *environment) (err error) {
	defer func() { err = errors.Annotate(err, "ratelimit: %w") }()

	if c.RateLimit == nil {
		return errors.ErrNoValue
	}

	errs := []error{
		validate.Positive("backoff_count", c.RateLimit.BackoffCount),
		validate.Positive("backoff_duration", c.RateLimit.BackoffDuration),
		validate.Positive("backoff_period", c.RateLimit.BackoffPeriod),
		validate.Positive("response_size_estimate", c.RateLimit.ResponseSizeEstimate),
	}

	errs = validate.Append(errs, "active_request_limit", c.RateLimit.ActiveRequestLimit)
	if envs.RateLimitAllowlistType != rlAllowlistTypeOff {
		errs = validate.Append(errs, "allowlist", c.RateLimit.Allowlist)
	}

	errs = validate.Append(errs, "connection_limit", c.RateLimit.ConnectionLimit)
	errs = validate.Append(errs, "ipv4", c.RateLimit.IPv4)
	errs = validate.Append(errs, "ipv6", c.RateLimit.IPv6)
	errs = validate.Append(errs, "quic", c.RateLimit.QUIC)
	errs = validate.Append(errs, "tcp", c.RateLimit.TCP)

	return errors.Join(errs...)
}

// parseConfig reads the configuration.
func parseConfig(confPath string) (c *configuration, err error) {
	// #nosec G304 -- Trust the path to the configuration file that is given
	// from the environment.
	yamlFile, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	c = &configuration{}
	err = yaml.Unmarshal(yamlFile, c)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	return c, nil
}
