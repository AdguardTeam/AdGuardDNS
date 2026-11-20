package profiledb_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardDNS/internal/agd"
	"github.com/AdguardTeam/AdGuardDNS/internal/agdtest"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnsmsg"
	"github.com/AdguardTeam/AdGuardDNS/internal/profiledb"
	"github.com/AdguardTeam/AdGuardDNS/internal/profiledb/filecacheopb"
	"github.com/AdguardTeam/AdGuardDNS/internal/profiledb/internal"
	"github.com/AdguardTeam/AdGuardDNS/internal/profiledb/internal/profiledbtest"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/testutil/faketime"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testClock is a common clock for tests.
var testClock = timeutil.SystemClock{}

func TestDefault(t *testing.T) {
	t.Parallel()

	const (
		devIdxDefault = iota
		devIdxAuto
	)

	devices := []*agd.Device{
		devIdxDefault: {
			ID:       profiledbtest.DeviceID,
			LinkedIP: testClientIPv4,
			DedicatedIPs: []netip.Addr{
				testDedicatedIPv4,
			},
		},
		devIdxAuto: {
			ID:           profiledbtest.DeviceIDAuto,
			HumanIDLower: profiledbtest.HumanIDLower,
		},
	}

	devicesCh := make(chan []*agd.Device, 2)
	devicesCh <- devices
	db := newDefaultProfileDB(t, devicesCh)

	t.Run("by_dedicated_ip", func(t *testing.T) {
		t.Parallel()

		ctx := profiledbtest.ContextWithTimeout(t)
		p, d, err := db.ProfileByDedicatedIP(ctx, testDedicatedIPv4)
		require.NoError(t, err)

		assert.Equal(t, profiledbtest.ProfileID, p.ID)
		assert.Equal(t, d, devices[devIdxDefault])
	})

	t.Run("by_device_id", func(t *testing.T) {
		t.Parallel()

		ctx := profiledbtest.ContextWithTimeout(t)
		p, d, err := db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		require.NoError(t, err)

		assert.Equal(t, profiledbtest.ProfileID, p.ID)
		assert.Equal(t, d, devices[devIdxDefault])
	})

	t.Run("by_human_id", func(t *testing.T) {
		t.Parallel()

		ctx := profiledbtest.ContextWithTimeout(t)
		p, d, err := db.ProfileByHumanID(ctx, profiledbtest.ProfileID, profiledbtest.HumanIDLower)
		require.NoError(t, err)

		assert.Equal(t, profiledbtest.ProfileID, p.ID)
		assert.Equal(t, d, devices[devIdxAuto])
	})

	t.Run("by_linked_ip", func(t *testing.T) {
		t.Parallel()

		ctx := profiledbtest.ContextWithTimeout(t)
		p, d, err := db.ProfileByLinkedIP(ctx, testClientIPv4)
		require.NoError(t, err)

		assert.Equal(t, profiledbtest.ProfileID, p.ID)
		assert.Equal(t, d, devices[devIdxDefault])
	})

	t.Run("by_profile_id", func(t *testing.T) {
		t.Parallel()

		ctx := profiledbtest.ContextWithTimeout(t)
		p, err := db.ProfileByID(ctx, profiledbtest.ProfileID)
		require.NoError(t, err)

		assert.Equal(t, profiledbtest.ProfileID, p.ID)
		assert.Equal(t, profiledbtest.AccountID, p.AccountID)
	})
}

func TestDefault_ProfileByDedicatedIP_removedDevice(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID: profiledbtest.DeviceID,
		DedicatedIPs: []netip.Addr{
			testDedicatedIPv4,
		},
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := profiledbtest.ContextWithTimeout(t)
	_, d, err := db.ProfileByDedicatedIP(ctx, testDedicatedIPv4)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device is removed.
	devicesCh <- nil

	ctx = profiledbtest.ContextWithTimeout(t)
	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		ctx = profiledbtest.ContextWithTimeout(t)
		_, d, err = db.ProfileByDedicatedIP(ctx, testDedicatedIPv4)

		return errors.Is(err, profiledb.ErrDeviceNotFound)
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_ProfileByDedicatedIP_deviceNewIP(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID: profiledbtest.DeviceID,
		DedicatedIPs: []netip.Addr{
			testDedicatedIPv4,
		},
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := context.Background()
	_, d, err := db.ProfileByDedicatedIP(ctx, testDedicatedIPv4)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device has a new IP.
	dev.DedicatedIPs[0] = testOtherDedicatedIPv4
	devicesCh <- []*agd.Device{dev}

	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		_, _, err = db.ProfileByDedicatedIP(ctx, testDedicatedIPv4)

		if !errors.Is(err, profiledb.ErrDeviceNotFound) {
			return false
		}

		_, d, err = db.ProfileByDedicatedIP(ctx, testOtherDedicatedIPv4)
		if err != nil {
			return false
		}

		return d != nil && d.ID == dev.ID
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_ProfileByHumanID_removedDevice(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID:           profiledbtest.DeviceIDAuto,
		HumanIDLower: profiledbtest.HumanIDLower,
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := context.Background()
	_, d, err := db.ProfileByHumanID(ctx, profiledbtest.ProfileID, profiledbtest.HumanIDLower)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device is removed.
	devicesCh <- nil

	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		_, d, err = db.ProfileByHumanID(ctx, profiledbtest.ProfileID, profiledbtest.HumanIDLower)

		return errors.Is(err, profiledb.ErrDeviceNotFound)
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_ProfileByHumanID_deviceNotAuto(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID:           profiledbtest.DeviceIDAuto,
		HumanIDLower: profiledbtest.HumanIDLower,
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := profiledbtest.ContextWithTimeout(t)
	_, d, err := db.ProfileByHumanID(ctx, profiledbtest.ProfileID, profiledbtest.HumanIDLower)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device is now a non-auto device.
	devicesCh <- []*agd.Device{{
		ID: profiledbtest.DeviceIDAuto,
	}}

	ctx = profiledbtest.ContextWithTimeout(t)
	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		ctx = profiledbtest.ContextWithTimeout(t)
		_, d, err = db.ProfileByHumanID(ctx, profiledbtest.ProfileID, profiledbtest.HumanIDLower)

		return errors.Is(err, profiledb.ErrDeviceNotFound)
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_ProfileByLinkedIP_removedDevice(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID:       profiledbtest.DeviceID,
		LinkedIP: testClientIPv4,
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := context.Background()
	_, d, err := db.ProfileByLinkedIP(ctx, testClientIPv4)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device is removed.
	devicesCh <- nil

	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		_, d, err = db.ProfileByLinkedIP(ctx, testClientIPv4)

		return errors.Is(err, profiledb.ErrDeviceNotFound)
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_ProfileByLinkedIP_deviceNewIP(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID:       profiledbtest.DeviceID,
		LinkedIP: testClientIPv4,
	}

	devicesCh := make(chan []*agd.Device, 2)

	// The first response, the device is still there.
	devicesCh <- []*agd.Device{dev}

	db := newDefaultProfileDB(t, devicesCh)

	ctx := context.Background()
	_, d, err := db.ProfileByLinkedIP(ctx, testClientIPv4)
	require.NoError(t, err)

	assert.Equal(t, d, dev)

	// The second response, the device has a new IP.
	dev.LinkedIP = testOtherClientIPv4
	devicesCh <- []*agd.Device{dev}

	err = db.Refresh(ctx)
	require.NoError(t, err)

	assert.Eventually(t, func() (ok bool) {
		_, _, err = db.ProfileByLinkedIP(ctx, testClientIPv4)

		if !errors.Is(err, profiledb.ErrDeviceNotFound) {
			return false
		}

		_, d, err = db.ProfileByLinkedIP(ctx, testOtherClientIPv4)
		if err != nil {
			return false
		}

		return d != nil && d.ID == dev.ID
	}, profiledbtest.Timeout, profiledbtest.Timeout/10)
}

func TestDefault_fileCache_success(t *testing.T) {
	t.Parallel()

	var gotSyncTime time.Time

	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		gotSyncTime = req.SyncTime

		return &profiledb.StorageProfilesResponse{}, nil
	}

	// Use the time with monotonic clocks stripped down.
	wantSyncTime := time.Now().Round(0).UTC()

	prof, dev := profiledbtest.NewProfile(t)

	cacheFilePath := filepath.Join(t.TempDir(), "profiles.pb")
	pbCache := filecacheopb.New(&filecacheopb.Config{
		Clock:                    testClock,
		Logger:                   profiledbtest.Logger,
		BaseCustomLogger:         profiledbtest.Logger,
		ProfileAccessConstructor: profiledbtest.ProfileAccessConstructor,
		CacheFilePath:            cacheFilePath,
		ResponseSizeEstimate:     profiledbtest.RespSzEst,
	})

	ctx := profiledbtest.ContextWithTimeout(t)
	n, err := pbCache.Store(ctx, &profiledb.FileCache{
		SyncTime: wantSyncTime,
		Profiles: []*agd.Profile{prof},
		Devices:  []*agd.Device{dev},
		Version:  internal.FileCacheVersion,
	})
	require.NoError(t, err)
	assert.Positive(t, n)

	db := newProfileDB(t, &profiledb.Config{
		Storage:          ps,
		FileCacheStorage: pbCache,
	})

	ctx = profiledbtest.ContextWithTimeout(t)
	require.NoError(t, db.Refresh(ctx))

	assert.Equal(t, wantSyncTime, gotSyncTime)

	p, d, err := db.ProfileByDeviceID(context.Background(), dev.ID)
	require.NoError(t, err)

	assert.Equal(t, dev, d)
	agdtest.AssertEqualProfile(t, prof, p)
}

func TestDefault_fileCache_badVersion(t *testing.T) {
	t.Parallel()

	storageCalled := false
	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		_ *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		storageCalled = true

		return &profiledb.StorageProfilesResponse{}, nil
	}

	cacheFilePath := filepath.Join(t.TempDir(), "profiles.pb")
	pbCache := filecacheopb.New(&filecacheopb.Config{
		Clock:                    testClock,
		Logger:                   profiledbtest.Logger,
		BaseCustomLogger:         profiledbtest.Logger,
		ProfileAccessConstructor: profiledbtest.ProfileAccessConstructor,
		CacheFilePath:            cacheFilePath,
		ResponseSizeEstimate:     profiledbtest.RespSzEst,
	})

	ctx := profiledbtest.ContextWithTimeout(t)
	n, err := pbCache.Store(ctx, &profiledb.FileCache{
		Version: 10000,
	})
	require.NoError(t, err)
	assert.Positive(t, n)

	db := newProfileDB(t, &profiledb.Config{
		Storage:          ps,
		FileCacheStorage: pbCache,
	})

	ctx = profiledbtest.ContextWithTimeout(t)
	require.NoError(t, db.Refresh(ctx))

	assert.True(t, storageCalled)
}

func TestDefault_fileCache_refresh(t *testing.T) {
	t.Parallel()

	prof, dev0 := profiledbtest.NewProfile(t)
	dev1 := profiledbtest.NewDevice(t, "dev1", "dev1")
	dev2 := profiledbtest.NewDevice(t, "dev2", "dev2")
	dev3 := profiledbtest.NewDevice(t, "dev3", "dev3")

	// Use the time with monotonic clocks stripped down.
	dbSyncTime := time.Now().Round(0).UTC()

	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		return &profiledb.StorageProfilesResponse{
			SyncTime: dbSyncTime,
			Profiles: []*agd.Profile{prof},
			Devices:  []*agd.Device{dev1},
		}, nil
	}

	cacheFilePath := filepath.Join(t.TempDir(), "profiles.pb")
	pbCache := filecacheopb.New(&filecacheopb.Config{
		Clock:                    testClock,
		Logger:                   profiledbtest.Logger,
		BaseCustomLogger:         profiledbtest.Logger,
		ProfileAccessConstructor: profiledbtest.ProfileAccessConstructor,
		CacheFilePath:            cacheFilePath,
		ResponseSizeEstimate:     profiledbtest.RespSzEst,
	})

	ctx := profiledbtest.ContextWithTimeout(t)
	n, err := pbCache.Store(ctx, &profiledb.FileCache{
		SyncTime: dbSyncTime,
		Profiles: []*agd.Profile{prof},
		Devices:  []*agd.Device{dev0},
		Version:  internal.FileCacheVersion,
	})
	require.NoError(t, err)
	assert.Positive(t, n)

	cacheFileIvl := time.Minute
	testTimeNow := dbSyncTime

	db := newProfileDB(t, &profiledb.Config{
		Clock: &faketime.Clock{OnNow: func() (now time.Time) {
			return testTimeNow
		}},
		Storage:          ps,
		FileCacheStorage: pbCache,
		CacheFileIvl:     cacheFileIvl,
		FullSyncIvl:      cacheFileIvl * 2,
	})

	// Check file cache content after init.
	assertCacheData(t, pbCache, dbSyncTime, prof, dev0)

	// Set time to next full sync interval.
	testTimeNow = testTimeNow.Add(cacheFileIvl * 2)

	// Full sync refresh with cache file update.
	require.NoError(t, db.Refresh(ctx))

	assertCacheData(t, pbCache, dbSyncTime, prof, dev1)

	// New device dev2 is added.
	newSyncTime := dbSyncTime.Add(time.Second)
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		return &profiledb.StorageProfilesResponse{
			SyncTime: newSyncTime,
			Profiles: []*agd.Profile{prof},
			Devices:  []*agd.Device{dev1, dev2},
		}, nil
	}

	// Partial sync refresh without file cache update.
	require.NoError(t, db.Refresh(ctx))

	assertCacheData(t, pbCache, dbSyncTime, prof, dev1)

	// New device dev3 is added.
	dbSyncTime = dbSyncTime.Add(time.Second)
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		return &profiledb.StorageProfilesResponse{
			SyncTime: dbSyncTime,
			Profiles: []*agd.Profile{prof},
			Devices:  []*agd.Device{dev1, dev2, dev3},
		}, nil
	}

	// Set time to next cache file interval.
	testTimeNow = testTimeNow.Add(cacheFileIvl)

	// Partial sync refresh with file cache update.
	require.NoError(t, db.Refresh(ctx))

	assertCacheData(t, pbCache, dbSyncTime, prof, dev1, dev2, dev3)
}

// assertCacheData checks that the file cache contains the expected profile and
// devices.
func assertCacheData(
	tb testing.TB,
	pbCache profiledb.FileCacheStorage,
	dbSyncTime time.Time,
	prof *agd.Profile,
	devs ...*agd.Device,
) {
	tb.Helper()

	ctx := profiledbtest.ContextWithTimeout(tb)

	gotCache, err := pbCache.Load(ctx)
	require.NoError(tb, err)
	assert.Equal(tb, dbSyncTime, gotCache.SyncTime)

	require.Len(tb, gotCache.Profiles, 1)
	assert.Equal(tb, prof.ID, gotCache.Profiles[0].ID)

	require.Len(tb, gotCache.Devices, len(devs))

	var gotDevIDs []agd.DeviceID
	for _, d := range gotCache.Devices {
		gotDevIDs = append(gotDevIDs, d.ID)
	}

	var wantDevIDs []agd.DeviceID
	for _, d := range devs {
		wantDevIDs = append(wantDevIDs, d.ID)
	}

	slices.Sort(gotDevIDs)
	slices.Sort(wantDevIDs)

	assert.Equal(tb, wantDevIDs, gotDevIDs)
}

func TestDefault_CreateAutoDevice(t *testing.T) {
	t.Parallel()

	wantDev := &agd.Device{
		ID:           profiledbtest.DeviceIDAuto,
		HumanIDLower: profiledbtest.HumanIDLower,
	}
	wantProf := &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profiledbtest.ProfileID,
		DeviceIDs:                nil,
		AutoDevicesEnabled:       true,
	}

	ps := &agdtest.ProfileStorage{
		OnCreateAutoDevice: func(
			_ context.Context,
			_ *profiledb.StorageCreateAutoDeviceRequest,
		) (resp *profiledb.StorageCreateAutoDeviceResponse, err error) {
			return &profiledb.StorageCreateAutoDeviceResponse{
				Device: wantDev,
			}, nil
		},
		OnProfiles: func(
			_ context.Context,
			_ *profiledb.StorageProfilesRequest,
		) (resp *profiledb.StorageProfilesResponse, err error) {
			return &profiledb.StorageProfilesResponse{
				Profiles: []*agd.Profile{wantProf},
				Devices:  nil,
			}, nil
		},
	}

	db := newProfileDB(t, &profiledb.Config{
		Storage: ps,
	})

	ctx := profiledbtest.ContextWithTimeout(t)
	require.NoError(t, db.Refresh(ctx))

	p, d, err := db.CreateAutoDevice(
		ctx,
		profiledbtest.ProfileID,
		profiledbtest.HumanID,
		agd.DeviceTypeOther,
	)
	require.NoError(t, err)

	assert.Equal(t, wantDev, d)
	assert.Equal(t, wantProf, p)
}

// newAccountIPProfile returns a profile with the given account IP configuration
// for tests.  accIPs must not be nil.
func newAccountIPProfile(
	tb testing.TB,
	profID agd.ProfileID,
	accIPs *agd.AccountIPConfig,
	deleted bool,
) (p *agd.Profile) {
	tb.Helper()

	return &agd.Profile{
		AccountIPConfig:          accIPs,
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profID,
		AccountID:                profiledbtest.AccountID,
		DeviceIDs:                container.NewMapSet[agd.DeviceID](),
		Deleted:                  deleted,
	}
}

// testAccIPv4 is the IPv4 address used as account IP for tests.
var testAccIPv4 = netip.MustParseAddr("192.0.2.5")

// newAccountIPs returns the account IP slice with the single testAccIPv4 for
// tests.
func newAccountIPs(enabled bool) (ips []*agd.AccountIP) {
	return []*agd.AccountIP{{
		Address: testAccIPv4,
		Enabled: enabled,
	}}
}

func TestDefault_IsAccountIP(t *testing.T) {
	t.Parallel()

	testOtherIPv4 := netip.MustParseAddr("192.0.2.6")

	testCases := []struct {
		prof *agd.Profile
		addr netip.Addr
		name string
		want bool
	}{{
		prof: newAccountIPProfile(
			t,
			profiledbtest.ProfileID,
			&agd.AccountIPConfig{Enabled: true, IPs: newAccountIPs(true)},
			false,
		),
		addr: testAccIPv4,
		name: "enabled",
		want: true,
	}, {
		prof: newAccountIPProfile(
			t,
			profiledbtest.ProfileID,
			&agd.AccountIPConfig{Enabled: true, IPs: newAccountIPs(false)},
			false,
		),
		addr: testAccIPv4,
		name: "ip_disabled",
		want: false,
	}, {
		prof: newAccountIPProfile(
			t,
			profiledbtest.ProfileID,
			&agd.AccountIPConfig{Enabled: false, IPs: newAccountIPs(true)},
			false,
		),
		addr: testAccIPv4,
		name: "config_disabled",
		want: false,
	}, {
		prof: newAccountIPProfile(
			t,
			profiledbtest.ProfileID,
			&agd.AccountIPConfig{Enabled: true, IPs: newAccountIPs(true)},
			true,
		),
		addr: testAccIPv4,
		name: "profile_deleted",
		want: false,
	}, {
		prof: newAccountIPProfile(
			t,
			profiledbtest.ProfileID,
			&agd.AccountIPConfig{Enabled: true, IPs: newAccountIPs(true)},
			false,
		),
		addr: testOtherIPv4,
		name: "unknown_addr",
		want: false,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ps := agdtest.NewProfileStorage()
			ps.OnProfiles = func(
				_ context.Context,
				_ *profiledb.StorageProfilesRequest,
			) (resp *profiledb.StorageProfilesResponse, err error) {
				return &profiledb.StorageProfilesResponse{Profiles: []*agd.Profile{tc.prof}}, nil
			}

			db := newProfileDB(t, &profiledb.Config{Storage: ps})

			ctx := profiledbtest.ContextWithTimeout(t)
			require.NoError(t, db.Refresh(ctx))

			assert.Equal(t, tc.want, db.IsAccountIP(ctx, tc.addr))
		})
	}
}

func TestDefault_IsAccountIP_refresh(t *testing.T) {
	t.Parallel()

	accIPs := &agd.AccountIPConfig{
		Enabled: true,
		IPs:     newAccountIPs(true),
	}

	var resp *profiledb.StorageProfilesResponse
	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		_ *profiledb.StorageProfilesRequest,
	) (r *profiledb.StorageProfilesResponse, err error) {
		return resp, nil
	}

	db := newProfileDB(t, &profiledb.Config{
		Storage: ps,
	})

	require.True(t, t.Run("refresh", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profiledbtest.ProfileID, accIPs, false),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("refresh_empty_addrs", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{newAccountIPProfile(
				t,
				profiledbtest.ProfileID,
				&agd.AccountIPConfig{Enabled: true},
				false,
			)},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.False(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("refresh_full", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{newAccountIPProfile(
				t,
				profiledbtest.ProfileID,
				accIPs,
				false,
			)},
		}

		require.NoError(t, db.RefreshFull(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("refresh_config_disabled", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{newAccountIPProfile(
				t,
				profiledbtest.ProfileID,
				&agd.AccountIPConfig{Enabled: false, IPs: newAccountIPs(true)},
				false,
			)},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.False(t, db.IsAccountIP(ctx, testAccIPv4))
	}))
}

// TestDefault_IsAccountIP_refreshMultipleProfiles tests that a partial refresh
// updates the account-address indexes for all profiles of an account, relying
// on the assumptions documented in Default.setAccountAddrs.
func TestDefault_IsAccountIP_refreshMultipleProfiles(t *testing.T) {
	t.Parallel()

	const (
		profID1 = agd.ProfileID("prof1")
		profID2 = agd.ProfileID("prof2")
	)

	accIPs := &agd.AccountIPConfig{
		Enabled: true,
		IPs:     newAccountIPs(true),
	}

	var resp *profiledb.StorageProfilesResponse
	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		_ *profiledb.StorageProfilesRequest,
	) (r *profiledb.StorageProfilesResponse, err error) {
		return resp, nil
	}

	db := newProfileDB(t, &profiledb.Config{
		Storage: ps,
	})

	require.True(t, t.Run("full_refresh", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profID1, accIPs, false),
				newAccountIPProfile(t, profID2, accIPs, false),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("partial_delete_lone_profile", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		// The update contains only the deleted profile, without the account's
		// surviving profiles, so the account address must still be present.
		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profID1, accIPs, true),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("partial_delete_one_profile", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profID1, accIPs, true),
				newAccountIPProfile(t, profID2, accIPs, false),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("partial_delete_all_profiles", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profID1, accIPs, true),
				newAccountIPProfile(t, profID2, accIPs, true),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.False(t, db.IsAccountIP(ctx, testAccIPv4))
	}))

	require.True(t, t.Run("partial_recreate", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)

		resp = &profiledb.StorageProfilesResponse{
			Profiles: []*agd.Profile{
				newAccountIPProfile(t, profID1, accIPs, false),
			},
		}

		require.NoError(t, db.Refresh(ctx))
		assert.True(t, db.IsAccountIP(ctx, testAccIPv4))
	}))
}

func TestDefault_deviceChanges(t *testing.T) {
	t.Parallel()

	var (
		devPrevName = &agd.Device{
			ID:   profiledbtest.DeviceID,
			Name: "Name 1",
		}

		devNewName = &agd.Device{
			ID:   profiledbtest.DeviceID,
			Name: "Name 2",
		}

		devAuto = &agd.Device{
			ID:           profiledbtest.DeviceIDAuto,
			HumanIDLower: profiledbtest.HumanIDLower,
		}
	)

	profBefore := &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profiledbtest.ProfileID,
		DeviceIDs: container.NewMapSet(
			profiledbtest.DeviceID,
			profiledbtest.DeviceIDAuto,
		),
		AutoDevicesEnabled: true,
	}

	profAfter := &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profiledbtest.ProfileID,
		DeviceIDs: container.NewMapSet(
			profiledbtest.DeviceID,
		),
		AutoDevicesEnabled: true,
	}

	var (
		strgRespFull = &profiledb.StorageProfilesResponse{
			SyncTime: time.Now(),
			Profiles: []*agd.Profile{profBefore},
			Devices:  []*agd.Device{devPrevName, devAuto},
		}

		strgRespChg = &profiledb.StorageDeviceChange{
			DeletedDeviceIDs: []agd.DeviceID{profiledbtest.DeviceIDAuto},
			IsPartial:        true,
		}

		strgRespPartial = &profiledb.StorageProfilesResponse{
			SyncTime: time.Now(),
			DeviceChanges: map[agd.ProfileID]*profiledb.StorageDeviceChange{
				profiledbtest.ProfileID: strgRespChg,
			},
			Profiles: []*agd.Profile{profAfter},
			Devices:  []*agd.Device{devNewName},
		}
	)

	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		if req.SyncTime.IsZero() {
			return strgRespFull, nil
		} else {
			return strgRespPartial, nil
		}
	}

	db := newProfileDB(t, &profiledb.Config{
		Storage: ps,
	})

	require.True(t, t.Run("after_full", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)
		require.NoError(t, db.RefreshFull(ctx))

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr := db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		require.NoError(t, dbErr)

		assert.Equal(t, profBefore, p)
		assert.Equal(t, devPrevName, d)

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr = db.ProfileByDeviceID(ctx, profiledbtest.DeviceIDAuto)
		require.NoError(t, dbErr)

		assert.Equal(t, profBefore, p)
		assert.Equal(t, devAuto, d)
	}))

	require.True(t, t.Run("after_partial", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)
		require.NoError(t, db.Refresh(ctx))

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr := db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		require.NoError(t, dbErr)

		assert.Equal(t, profAfter, p)
		assert.Equal(t, devNewName, d)

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr = db.ProfileByDeviceID(ctx, profiledbtest.DeviceIDAuto)
		assert.ErrorIs(t, dbErr, profiledb.ErrDeviceNotFound)
		assert.Nil(t, p)
		assert.Nil(t, d)
	}))
}

func TestDefault_noDeviceChanges(t *testing.T) {
	t.Parallel()

	dev := &agd.Device{
		ID: profiledbtest.DeviceID,
	}

	profBefore := &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profiledbtest.ProfileID,
		FilteringEnabled:         true,
		DeviceIDs:                container.NewMapSet(profiledbtest.DeviceID),
	}

	profAfter := &agd.Profile{
		AccountIPConfig:          &agd.AccountIPConfig{},
		CustomDomains:            &agd.AccountCustomDomains{},
		AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
		BlockingMode:             &dnsmsg.BlockingModeNullIP{},
		SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
		ID:                       profiledbtest.ProfileID,
		FilteringEnabled:         false,
		DeviceIDs:                container.NewMapSet(profiledbtest.DeviceID),
	}

	var (
		strgRespFull = &profiledb.StorageProfilesResponse{
			SyncTime: time.Now(),
			Profiles: []*agd.Profile{profBefore},
			Devices:  []*agd.Device{dev},
		}

		strgRespChg = &profiledb.StorageDeviceChange{
			DeletedDeviceIDs: []agd.DeviceID{},
			IsPartial:        true,
		}

		strgRespPartial = &profiledb.StorageProfilesResponse{
			SyncTime: time.Now(),
			DeviceChanges: map[agd.ProfileID]*profiledb.StorageDeviceChange{
				profiledbtest.ProfileID: strgRespChg,
			},
			Profiles: []*agd.Profile{profAfter},
			Devices:  []*agd.Device{},
		}
	)

	ps := agdtest.NewProfileStorage()
	ps.OnProfiles = func(
		_ context.Context,
		req *profiledb.StorageProfilesRequest,
	) (resp *profiledb.StorageProfilesResponse, err error) {
		if req.SyncTime.IsZero() {
			return strgRespFull, nil
		} else {
			return strgRespPartial, nil
		}
	}

	db := newProfileDB(t, &profiledb.Config{
		Storage: ps,
	})

	require.True(t, t.Run("after_full", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)
		require.NoError(t, db.RefreshFull(ctx))

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr := db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		require.NoError(t, dbErr)

		assert.Equal(t, profBefore, p)
		assert.Equal(t, dev, d)
	}))

	require.True(t, t.Run("after_partial", func(t *testing.T) {
		ctx := profiledbtest.ContextWithTimeout(t)
		require.NoError(t, db.Refresh(ctx))

		ctx = profiledbtest.ContextWithTimeout(t)
		p, d, dbErr := db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		require.NoError(t, dbErr)

		assert.Equal(t, profAfter, p)
		assert.Equal(t, dev, d)
	}))
}

func BenchmarkDefault_ProfileByDeviceID(b *testing.B) {
	existingDev := &agd.Device{
		ID: profiledbtest.DeviceID,
	}

	devicesCh := make(chan []*agd.Device, 1)
	devicesCh <- []*agd.Device{existingDev}
	db := newDefaultProfileDB(b, devicesCh)

	ctx := context.Background()

	var (
		prof *agd.Profile
		dev  *agd.Device
		err  error
	)

	b.Run("success", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByDeviceID(ctx, profiledbtest.DeviceID)
		}

		assert.NotNil(b, prof)
		assert.NotNil(b, dev)
		assert.NoError(b, err)
	})

	const wrongDevID = profiledbtest.DeviceID + "_bad"

	b.Run("not_found", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByDeviceID(ctx, wrongDevID)
		}

		assert.Nil(b, prof)
		assert.Nil(b, dev)
		assert.ErrorIs(b, err, profiledb.ErrDeviceNotFound)
	})

	// Most recent results:
	//
	//	goos: linux
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/AdGuardDNS/internal/profiledb
	//	cpu: AMD Ryzen 7 PRO 4750U with Radeon Graphics
	//	BenchmarkDefault_ProfileByDeviceID/success-16         	31104525	        37.61 ns/op	       0 B/op	       0 allocs/op
	//	BenchmarkDefault_ProfileByDeviceID/not_found-16       	60978588	        18.41 ns/op	       0 B/op	       0 allocs/op
}

func BenchmarkDefault_ProfileByLinkedIP(b *testing.B) {
	existingDev := &agd.Device{
		ID:       profiledbtest.DeviceID,
		LinkedIP: testClientIPv4,
	}

	devicesCh := make(chan []*agd.Device, 1)
	devicesCh <- []*agd.Device{existingDev}
	db := newDefaultProfileDB(b, devicesCh)

	ctx := context.Background()

	var (
		prof *agd.Profile
		dev  *agd.Device
		err  error
	)

	b.Run("success", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByLinkedIP(ctx, testClientIPv4)
		}

		assert.NotNil(b, prof)
		assert.NotNil(b, dev)
		assert.NoError(b, err)
	})

	b.Run("not_found", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByLinkedIP(ctx, testOtherClientIPv4)
		}

		assert.Nil(b, prof)
		assert.Nil(b, dev)
		assert.ErrorIs(b, err, profiledb.ErrDeviceNotFound)
	})

	// Most recent results:
	//
	//	goos: linux
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/AdGuardDNS/internal/profiledb
	//	cpu: AMD Ryzen 7 PRO 4750U with Radeon Graphics
	//	BenchmarkDefault_ProfileByLinkedIP/success-16         	18498074	        63.25 ns/op	       0 B/op	       0 allocs/op
	//	BenchmarkDefault_ProfileByLinkedIP/not_found-16       	46330509	        23.94 ns/op	       0 B/op	       0 allocs/op
}

func BenchmarkDefault_ProfileByDedicatedIP(b *testing.B) {
	existingDev := &agd.Device{
		ID: profiledbtest.DeviceID,
		DedicatedIPs: []netip.Addr{
			testClientIPv4,
		},
	}

	devicesCh := make(chan []*agd.Device, 1)
	devicesCh <- []*agd.Device{existingDev}
	db := newDefaultProfileDB(b, devicesCh)

	ctx := context.Background()

	var (
		prof *agd.Profile
		dev  *agd.Device
		err  error
	)

	b.Run("success", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByDedicatedIP(ctx, testClientIPv4)
		}

		assert.NotNil(b, prof)
		assert.NotNil(b, dev)
		assert.NoError(b, err)
	})

	b.Run("not_found", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			prof, dev, err = db.ProfileByDedicatedIP(ctx, testOtherClientIPv4)
		}

		assert.Nil(b, prof)
		assert.Nil(b, dev)
		assert.ErrorIs(b, err, profiledb.ErrDeviceNotFound)
	})

	// Most recent results:
	//
	//	goos: linux
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/AdGuardDNS/internal/profiledb
	//	cpu: AMD Ryzen 7 PRO 4750U with Radeon Graphics
	//	BenchmarkDefault_ProfileByDedicatedIP/success-16         	18668960	        63.51 ns/op	       0 B/op	       0 allocs/op
	//	BenchmarkDefault_ProfileByDedicatedIP/not_found-16       	57252513	        19.94 ns/op	       0 B/op	       0 allocs/op
}
