package devicefinder_test

import (
	"cmp"
	"context"
	"crypto/tls"
	"net/netip"
	"net/url"
	"os"
	"path"
	"testing"

	"github.com/AdguardTeam/AdGuardDNS/internal/agd"
	"github.com/AdguardTeam/AdGuardDNS/internal/agdnet"
	"github.com/AdguardTeam/AdGuardDNS/internal/agdtest"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnsmsg"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnsserver"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnsserver/dnsservertest"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnssvc/internal/devicefinder"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnssvc/internal/dnssvctest"
	"github.com/AdguardTeam/AdGuardDNS/internal/profiledb"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

func TestMain(m *testing.M) {
	srvPlainWithBindData.SetBindConfigs(agdnet.BindConfigs{{
		ListenConfig: &agdtest.ListenConfig{},
		Addr: &agdnet.BindConfigAddrPrefix{
			// TODO(a.garipov): Move to dnssvctest?
			Prefix: netip.MustParsePrefix("192.0.2.0/30"),
			Net:    "udp",
			Port:   53,
		},
	}})

	os.Exit(m.Run())
}

// testLogger is the common logger for tests.
var testLogger = slogutil.NewDiscardLogger()

// Common requests for tests.
var (
	reqNormal = dnsservertest.NewReq(
		dnssvctest.DomainFQDN,
		dns.TypeA,
		dns.ClassINET,
	)
	reqEDNS = dnsservertest.NewReq(
		dnssvctest.DomainFQDN,
		dns.TypeA,
		dns.ClassINET,
		dnsservertest.SectionExtra{
			newExtraOPT(1234, []byte{5, 6, 7, 8}),
		},
	)
	reqEDNSDevID = dnsservertest.NewReq(
		dnssvctest.DomainFQDN,
		dns.TypeA,
		dns.ClassINET,
		dnsservertest.SectionExtra{
			newExtraOPT(devicefinder.DnsmasqCPEIDOption, []byte(dnssvctest.DeviceID)),
		},
	)
	reqEDNSBadDevID = dnsservertest.NewReq(
		dnssvctest.DomainFQDN,
		dns.TypeA,
		dns.ClassINET,
		dnsservertest.SectionExtra{
			newExtraOPT(devicefinder.DnsmasqCPEIDOption, []byte("!!!")),
		},
	)
)

// testPassword is the common password for tests.
//
// TODO(a.garipov): Move to dnssvctest?
const testPassword = "123456"

// newExtraOPT returns a new dns.OPT with a local option with the given code and
// data.
func newExtraOPT(code uint16, data []byte) (opt *dns.OPT) {
	return &dns.OPT{
		Hdr: dns.RR_Header{
			Rrtype: dns.TypeOPT,
		},
		Option: []dns.EDNS0{&dns.EDNS0_LOCAL{
			Code: code,
			Data: data,
		}},
	}
}

// Common servers for tests.
var (
	srvPlain = &agd.Server{
		Protocol:        agd.ProtoDNS,
		LinkedIPEnabled: false,
	}
	srvPlainWithLinkedIP = &agd.Server{
		Protocol:        agd.ProtoDNS,
		LinkedIPEnabled: true,
	}
	srvDoH = &agd.Server{
		Protocol: agd.ProtoDoH,
	}
	srvDoQ = &agd.Server{
		Protocol: agd.ProtoDoQ,
	}
	srvDoT = &agd.Server{
		Protocol: agd.ProtoDoT,
	}

	// NOTE:  The bind data are set in [TestMain].
	srvPlainWithBindData = &agd.Server{
		Protocol:        agd.ProtoDNS,
		LinkedIPEnabled: false,
	}
)

// Common test data for custom domain tests.
const (
	testCustomDomain = "custom.example"

	testProfIDOtherStr   = "prof5678"
	testProfIDSameAccStr = "prof9999"

	testDevIDOtherStr   = "dev5678"
	testDevIDSameAccStr = "dev9999"

	testCliSrvNameDev = dnssvctest.DeviceIDStr + "." + testCustomDomain
)

// Common profiles, devices, and results for tests.
var (
	testProfNormal = &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       dnssvctest.ProfileID,
		AccountID:                dnssvctest.AccountID,
		DeviceIDs:                container.NewMapSet(dnssvctest.DeviceID),
		Deleted:                  false,
	}

	testProfOther = &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       testProfIDOtherStr,
		AccountID:                dnssvctest.AccountID + 1,
		DeviceIDs:                container.NewMapSet(dnssvctest.DeviceID),
		Deleted:                  false,
	}

	testProfSameAcc = &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       testProfIDSameAccStr,
		AccountID:                dnssvctest.AccountID,
		DeviceIDs:                container.NewMapSet(agd.DeviceID(testDevIDSameAccStr)),
		Deleted:                  false,
	}

	testProfDeleted = &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       dnssvctest.ProfileID,
		AccountID:                dnssvctest.AccountID,
		DeviceIDs:                container.NewMapSet(dnssvctest.DeviceID),
		Deleted:                  true,
	}

	testDevNormal = &agd.Device{
		Auth: &agd.AuthSettings{
			Enabled: false,
		},
		ID:       dnssvctest.DeviceID,
		LinkedIP: dnssvctest.LinkedAddr,
	}

	testDevAuto = &agd.Device{
		Auth: &agd.AuthSettings{
			Enabled: false,
		},
		ID:           dnssvctest.DeviceID,
		HumanIDLower: dnssvctest.HumanIDLower,
	}

	testDevSameAcc = &agd.Device{
		Auth: &agd.AuthSettings{
			Enabled: false,
		},
		ID:       testDevIDSameAccStr,
		LinkedIP: dnssvctest.LinkedAddr,
	}

	testResNormal = &agd.DeviceResultOK{
		Device:  testDevNormal,
		Profile: testProfNormal,
	}

	resAuto = &agd.DeviceResultOK{
		Device:  testDevAuto,
		Profile: testProfNormal,
	}
)

// newDevAuth returns a new device with the given parameters for tests.
func newDevAuth(dohAuthOnly, passwdMatches bool) (d *agd.Device) {
	return &agd.Device{
		Auth: &agd.AuthSettings{
			PasswordHash: &agdtest.Authenticator{
				OnAuthenticate: func(_ context.Context, _ []byte) (ok bool) {
					return passwdMatches
				},
			},
			Enabled:     true,
			DoHAuthOnly: dohAuthOnly,
		},
		ID: dnssvctest.DeviceID,
	}
}

// newOnProfileByDedicatedIP returns a function with the type of
// [agdtest.ProfileDB.OnProfileByDedicatedIP] that returns p and d only when
// localIP is equal to the given one.
func newOnProfileByDedicatedIP(
	wantLocalIP netip.Addr,
) (f func(_ context.Context, localIP netip.Addr) (p *agd.Profile, d *agd.Device, err error)) {
	return func(_ context.Context, localIP netip.Addr) (p *agd.Profile, d *agd.Device, err error) {
		if localIP == wantLocalIP {
			return testProfNormal, testDevNormal, nil
		}

		return nil, nil, profiledb.ErrDeviceNotFound
	}
}

// newOnProfileByDeviceID returns a function with the type of
// [agdtest.ProfileDB.OnProfileByDeviceID] that returns p and d only when devID
// is equal to the given one.
func newOnProfileByDeviceID(
	wantDevID agd.DeviceID,
) (f func(_ context.Context, devID agd.DeviceID) (p *agd.Profile, d *agd.Device, err error)) {
	return func(_ context.Context, devID agd.DeviceID) (p *agd.Profile, d *agd.Device, err error) {
		if devID == wantDevID {
			return testProfNormal, testDevNormal, nil
		}

		return nil, nil, profiledb.ErrDeviceNotFound
	}
}

// newOnProfileByHumanID returns a function with the type of
// [agdtest.ProfileDB.OnProfileByHumanID] that returns p and d only when id and
// humanID are equal to the given one.
func newOnProfileByHumanID(
	wantProfID agd.ProfileID,
	wantHumanID agd.HumanIDLower,
) (
	f func(
		_ context.Context,
		id agd.ProfileID,
		humanID agd.HumanIDLower,
	) (p *agd.Profile, d *agd.Device, err error),
) {
	return func(
		_ context.Context,
		id agd.ProfileID,
		humanID agd.HumanIDLower,
	) (p *agd.Profile, d *agd.Device, err error) {
		if id == wantProfID && humanID == wantHumanID {
			return testProfNormal, testDevAuto, nil
		}

		return nil, nil, profiledb.ErrDeviceNotFound
	}
}

// newOnProfileByID returns a function with the type of
// [agdtest.ProfileDB.OnProfileByID] that returns p only when id is equal to the
// given one.
func newOnProfileByID(
	wantProfID agd.ProfileID,
) (
	f func(
		_ context.Context,
		id agd.ProfileID,
	) (p *agd.Profile, err error),
) {
	return func(
		_ context.Context,
		id agd.ProfileID,
	) (p *agd.Profile, err error) {
		if id == wantProfID {
			return testProfNormal, nil
		}

		return nil, profiledb.ErrProfileNotFound
	}
}

// newOnProfileByLinkedIP returns a function with the type of
// [agdtest.ProfileDB.OnProfileByLinkedIP] that returns p and d only when
// remoteIP is equal to the given one.
func newOnProfileByLinkedIP(
	wantRemoteIP netip.Addr,
) (f func(_ context.Context, remoteIP netip.Addr) (p *agd.Profile, d *agd.Device, err error)) {
	return func(_ context.Context, remoteIP netip.Addr) (p *agd.Profile, d *agd.Device, err error) {
		if remoteIP == wantRemoteIP {
			return testProfNormal, testDevNormal, nil
		}

		return nil, nil, profiledb.ErrDeviceNotFound
	}
}

// newOnIsAccountIPFalse returns a function with the type of
// [agdtest.ProfileDB.OnIsAccountIP] that always returns false.
func newOnIsAccountIPFalse() (f func(_ context.Context, _ netip.Addr) (ok bool)) {
	return func(_ context.Context, _ netip.Addr) (ok bool) {
		return false
	}
}

// assertEqualResult is a helper that uses [assert.Equal] for all result types
// except [*agd.DeviceResultError], for which it uses [testutil.AssertErrorMsg].
func assertEqualResult(tb testing.TB, want, got agd.DeviceResult) {
	tb.Helper()

	switch want := want.(type) {
	case *agd.DeviceResultError:
		gotRE := testutil.RequireTypeAssert[*agd.DeviceResultError](tb, got)
		testutil.AssertErrorMsg(tb, want.Err.Error(), gotRE.Err)
	default:
		assert.Equal(tb, want, got)
	}
}

// newDefault is a helper for creating device finders for tests.  c may be nil,
// and all zero-value fields in c are replaced with defaults for tests.  The
// default server is [srvDoH].
func newDefault(tb testing.TB, c *devicefinder.Config) (f *devicefinder.Default) {
	tb.Helper()

	c = cmp.Or(c, &devicefinder.Config{})

	c.HumanIDParser = cmp.Or(c.HumanIDParser, agd.NewHumanIDParser())
	c.Logger = cmp.Or(c.Logger, testLogger)
	c.Server = cmp.Or(c.Server, srvDoH)
	c.CustomDomainDB = cmp.Or[devicefinder.CustomDomainDB](
		c.CustomDomainDB,
		devicefinder.EmptyCustomDomainDB{},
	)
	c.Metrics = cmp.Or[devicefinder.Metrics](c.Metrics, devicefinder.EmptyMetrics{})
	c.ProfileDB = cmp.Or[profiledb.Interface](c.ProfileDB, agdtest.NewProfileDB())

	return devicefinder.NewDefault(c)
}

func TestDefault_Find_dnscrypt(t *testing.T) {
	t.Parallel()

	df := newDefault(t, &devicefinder.Config{
		Server: &agd.Server{
			Protocol: agd.ProtoDNSCrypt,
		},
	})

	ctx := testutil.ContextWithTimeout(t, dnssvctest.Timeout)
	r := df.Find(ctx, reqNormal, dnssvctest.ClientAddrPort, dnssvctest.ServerAddrPort)
	assert.Nil(t, r)
}

func BenchmarkDefault(b *testing.B) {
	profDB := &agdtest.ProfileDB{
		OnCreateAutoDevice: func(
			ctx context.Context,
			profID agd.ProfileID,
			humanID agd.HumanID,
			typ agd.DeviceType,
		) (p *agd.Profile, d *agd.Device, err error) {
			panic(testutil.UnexpectedCall(ctx, profID, humanID, typ))
		},

		OnProfileByDedicatedIP: func(
			_ context.Context,
			_ netip.Addr,
		) (p *agd.Profile, d *agd.Device, err error) {
			return testProfNormal, testDevNormal, nil
		},

		OnProfileByDeviceID: func(
			_ context.Context,
			_ agd.DeviceID,
		) (p *agd.Profile, d *agd.Device, err error) {
			return testProfNormal, testDevNormal, nil
		},

		OnProfileByHumanID: func(
			_ context.Context,
			_ agd.ProfileID,
			_ agd.HumanIDLower,
		) (p *agd.Profile, d *agd.Device, err error) {
			return testProfNormal, testDevNormal, nil
		},

		OnProfileByLinkedIP: func(
			_ context.Context,
			_ netip.Addr,
		) (p *agd.Profile, d *agd.Device, err error) {
			return testProfNormal, testDevNormal, nil
		},
	}

	benchCases := []struct {
		conf       *devicefinder.Config
		req        *dns.Msg
		srvReqInfo *dnsserver.RequestInfo
		name       string
	}{{
		conf: &devicefinder.Config{
			Server:        srvDoT,
			ProfileDB:     profDB,
			DeviceDomains: []string{dnssvctest.DomainForDevices},
		},
		req:        reqNormal,
		srvReqInfo: dnssvctest.NewRequestInfo(dnssvctest.DeviceIDSrvName),
		name:       "dot",
	}, {
		conf: &devicefinder.Config{
			ProfileDB:     profDB,
			DeviceDomains: []string{dnssvctest.DomainForDevices},
		},
		req: reqNormal,
		srvReqInfo: &dnsserver.RequestInfo{
			TLS: &tls.ConnectionState{
				ServerName: dnssvctest.DeviceIDSrvName,
			},
			URL: &url.URL{
				Path: dnsserver.PathDoH,
			},
		},
		name: "doh_domain",
	}, {
		conf: &devicefinder.Config{
			ProfileDB:     profDB,
			DeviceDomains: []string{dnssvctest.DomainForDevices},
		},
		req: reqNormal,
		srvReqInfo: &dnsserver.RequestInfo{
			TLS: &tls.ConnectionState{
				ServerName: dnssvctest.DomainForDevices,
			},
			URL: &url.URL{
				Path: path.Join(dnsserver.PathDoH, dnssvctest.DeviceIDStr),
			},
		},
		name: "doh_path",
	}, {
		conf: &devicefinder.Config{
			Server:        srvPlain,
			ProfileDB:     profDB,
			DeviceDomains: nil,
		},
		req:        reqEDNSDevID,
		srvReqInfo: &dnsserver.RequestInfo{},
		name:       "dns_edns",
	}, {
		conf: &devicefinder.Config{
			Server:        srvPlainWithBindData,
			ProfileDB:     profDB,
			DeviceDomains: nil,
		},
		req:        reqNormal,
		srvReqInfo: &dnsserver.RequestInfo{},
		name:       "dns_laddr",
	}, {
		conf: &devicefinder.Config{
			Server:        srvPlainWithLinkedIP,
			ProfileDB:     profDB,
			DeviceDomains: nil,
		},
		req:        reqNormal,
		srvReqInfo: &dnsserver.RequestInfo{},
		name:       "dns_raddr",
	}}

	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			df := newDefault(b, bc.conf)

			ctx := testutil.ContextWithTimeout(b, dnssvctest.Timeout)
			ctx = dnsserver.ContextWithRequestInfo(ctx, bc.srvReqInfo)

			var devRes agd.DeviceResult

			b.ReportAllocs()
			for b.Loop() {
				devRes = df.Find(
					ctx,
					bc.req,
					dnssvctest.ClientAddrPort,
					dnssvctest.ServerAddrPort,
				)
			}

			_ = testutil.RequireTypeAssert[*agd.DeviceResultOK](b, devRes)
		})
	}

	// Most recent results:
	//
	//	goos: darwin
	//	goarch: arm64
	//	pkg: github.com/AdguardTeam/AdGuardDNS/internal/dnssvc/internal/devicefinder
	//	cpu: Apple M4 Pro
	//	BenchmarkDefault/dot-14         	10459483	        97.02 ns/op	      32 B/op	       2 allocs/op
	//	BenchmarkDefault/doh_domain-14  	 8476426	       137.6 ns/op	      80 B/op	       4 allocs/op
	//	BenchmarkDefault/doh_path-14    	10407285	       115.0 ns/op	      96 B/op	       4 allocs/op
	//	BenchmarkDefault/dns_edns-14    	20500117	        59.30 ns/op	      40 B/op	       3 allocs/op
	//	BenchmarkDefault/dns_laddr-14   	38525283	        31.96 ns/op	      16 B/op	       1 allocs/op
	//	BenchmarkDefault/dns_raddr-14   	40452277	        29.88 ns/op	      16 B/op	       1 allocs/op
}
