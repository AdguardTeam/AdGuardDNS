#!/bin/sh

verbose="${VERBOSE:-0}"
readonly verbose

set -e -f -u

# Set verbosity.
if [ "$verbose" -gt '0' ]; then
	set -x
fi

# Build the project.
make VERBOSE="$verbose" OUT='./agdns' go-build

# Prepare required directories and files.
mkdir -p ./test/

config_path="${CONFIG_PATH:-./config.yaml}"
readonly config_path

if [ ! -f "$config_path" ]; then
	cat <<-'EOF' >"$config_path"
		ratelimit:
		  active_request_limit: {}
		  response_size_estimate: 1KB
		  ipv4:
		    count: 300
		    interval: 10s
		    subnet_key_len: 24
		  ipv6:
		    count: 3000
		    interval: 10s
		    subnet_key_len: 48
		  backoff_period: 10m
		  backoff_count: 1000
		  backoff_duration: 1h
		  connection_limit: {}
		  quic: {}
		  tcp: {}
		access: {}
		cache:
		  type: 'simple'
		  ttl_override: {}
		upstream:
		  servers:
		    - address: '8.8.8.8:53'
		      timeout: 2s
		  fallback:
		    servers:
		      - address: '1.1.1.1:53'
		        timeout: 1s
		  healthcheck: {}
		dns:
		  read_timeout: 2s
		  tcp_idle_timeout: 30s
		  write_timeout: 2s
		  handle_timeout: 1s
		  max_udp_response_size: 1024B
		dnsdb: {}
		backend:
		  timeout: 1h
		  refresh_interval: 1h
		  full_refresh_interval: 1h
		  full_refresh_retry_interval: 1h
		  bill_stat_interval: 1h
		query_log:
		  file: {}
		geoip:
		  host_cache_size: 100
		  ip_cache_size: 100
		  refresh_interval: 1h
		check:
		  domains:
		    - dnscheck.adguard-dns.com
		  node_location: 'ams'
		  ipv4:
		    - 192.0.2.1
		  ipv6:
		    - 2001:db8::1
		tls: {}
		server_groups:
		  - name: 'test'
		    ddr:
		      enabled: false
		    servers:
		      - name: 'default'
		        protocol: 'dns'
		        linked_ip_enabled: false
		        bind_addresses:
		          - '127.0.0.1:53'
		    profiles_enabled: false
		connectivity_check:
		  probe_ipv4: '8.8.8.8:53'
		network: {}
	EOF
else
	printf 'WARNING: config file at "%s" already exists; using existing one\n' "$config_path"
fi

# Set the environment variables that are not set already.
while read -r name default_value; do
	if ! value="$(printenv "$name")"; then
		value="$default_value"
	fi

	export "${name}=${value}"
	readonly "${name}"
done <<-EOF
	CONFIG_PATH                     ./config.yaml
	CUSTOM_DOMAINS_ENABLED          0
	DNSCHECK_CACHE_KV_SIZE          100
	DNSCHECK_KV_TYPE                cache
	GEOIP_ASN_PATH                  ./internal/geoip/testdata/GeoIP2-ISP-Test.mmdb
	GEOIP_COUNTRY_PATH              ./internal/geoip/testdata/GeoIP2-Country-Test.mmdb
	LISTEN_ADDR                     127.0.0.1
	LISTEN_PORT                     6060
	NODE_NAME                       eu-1.dns.example.local
	QUERYLOG_PATH                   ./test/querylog.jsonl
	RATELIMIT_ALLOWLIST_TYPE        off
	SENTRY_DSN                      http://user:password@www.example.com/123
	SESSION_TICKET_REFRESH_INTERVAL 1h
	SESSION_TICKET_TYPE             local
	STANDARD_ACCESS_TYPE            off
	VERBOSE                         0
EOF

if [ "$verbose" -gt '0' ]; then
	env
fi

# Run the server.
exec ./agdns
