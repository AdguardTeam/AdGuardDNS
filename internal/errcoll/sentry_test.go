package errcoll_test

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdguardTeam/AdGuardDNS/internal/agd"
	"github.com/AdguardTeam/AdGuardDNS/internal/agdtest"
	"github.com/AdguardTeam/AdGuardDNS/internal/dnsmsg"
	"github.com/AdguardTeam/AdGuardDNS/internal/errcoll"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/requestid"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/testutil/sentrytest"
	"github.com/AdguardTeam/golibs/version"
	"github.com/getsentry/sentry-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSentryErrorCollector_Collect(t *testing.T) {
	t.Parallel()

	gotEventCh := make(chan *sentry.Event, 1)
	tr := sentrytest.NewTransport()
	tr.OnConfigure = func(_ sentry.ClientOptions) {}
	tr.OnSendEvent = func(e *sentry.Event) {
		testutil.RequireSend(t, gotEventCh, e, testTimeout)
	}

	c := newTestSentryCollector(t, tr)

	const devID = "dev1234"
	const fltGrpID = "fg1234"
	const profID = "prof1234"

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	ctx = agd.ContextWithRequestInfo(ctx, &agd.RequestInfo{
		DeviceResult: &agd.DeviceResultOK{
			Device: &agd.Device{ID: devID},
			Profile: &agd.Profile{
				ID:                       profID,
				AccountIPConfig:          &agd.AccountIPConfig{},
				CustomDomains:            &agd.AccountCustomDomains{},
				AdultBlockingMode:        &dnsmsg.BlockingModeNullIP{},
				BlockingMode:             &dnsmsg.BlockingModeNullIP{},
				SafeBrowsingBlockingMode: &dnsmsg.BlockingModeNullIP{},
				AccountID:                123,
				DeviceIDs:                container.NewMapSet(agd.DeviceID(devID)),
				Deleted:                  false,
			},
		},
		FilteringGroup: &agd.FilteringGroup{ID: fltGrpID},
		Messages:       agdtest.NewConstructor(t),
	})

	origErr := errors.Error("test error")
	err := fmt.Errorf("wrapped: %w", origErr)
	c.Collect(ctx, err)

	gotEvent, ok := testutil.RequireReceive(t, gotEventCh, testTimeout)
	require.True(t, ok)
	require.NotNil(t, gotEvent)

	// TODO(a.garipov): Use a transport that is closer to the real one and check
	// other fields of gotEvent such as Version.

	gotExceptions := gotEvent.Exception
	require.NotEmpty(t, gotExceptions)

	assert.Equal(t, origErr.Error(), gotExceptions[0].Value)

	gotExc := gotExceptions[len(gotExceptions)-1]
	assert.Equal(t, err.Error(), gotExc.Value)

	gotTags := maps.Clone(gotEvent.Tags)
	delete(gotTags, "git_revision")

	wantTags := map[string]string{
		"device_id":          devID,
		"filtering_group_id": fltGrpID,
		"profile_id":         profID,
	}
	assert.Equal(t, wantTags, gotTags)
}

func TestSentryErrorCollector_CollectRequest(t *testing.T) {
	t.Parallel()

	const reqMethod = http.MethodPost
	const reqPath = "/test"

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	req, err := http.NewRequestWithContext(ctx, reqMethod, reqPath, http.NoBody)
	require.NoError(t, err)

	w := httptest.NewRecorder()

	t.Run("non_reportable_error", func(t *testing.T) {
		t.Parallel()

		// Panics if an event is sent, proving that no sending happens for
		// non-reportable errors.
		tr := sentrytest.NewTransport()
		tr.OnConfigure = func(_ sentry.ClientOptions) {}

		c := newTestSentryCollector(t, tr)

		c.CollectRequest(ctx, nonReportableError{}, w, req)
	})

	t.Run("reportable_error", func(t *testing.T) {
		t.Parallel()

		gotEventCh := make(chan *sentry.Event, 1)

		tr := sentrytest.NewTransport()
		tr.OnConfigure = func(_ sentry.ClientOptions) {}
		tr.OnSendEvent = func(e *sentry.Event) {
			testutil.RequireSend(t, gotEventCh, e, testTimeout)
		}

		c := newTestSentryCollector(t, tr)

		reqID := requestid.New()
		ctxWithReqID := requestid.ContextWithRequestID(ctx, reqID)

		origErr := errors.Error("test error")
		c.CollectRequest(ctxWithReqID, origErr, w, req)

		gotEvent, ok := testutil.RequireReceive(t, gotEventCh, testTimeout)
		require.True(t, ok)
		require.NotNil(t, gotEvent)

		gotExceptions := gotEvent.Exception
		require.NotEmpty(t, gotExceptions)

		assert.Equal(t, origErr.Error(), gotExceptions[0].Value)

		gotRequest := gotEvent.Request
		require.NotNil(t, gotRequest)
		assert.Equal(t, reqMethod, gotRequest.Method)
		assert.Equal(t, "http://"+reqPath, gotRequest.URL)

		require.NotNil(t, gotEvent.Tags)
		assert.Equal(t, string(reqID), gotEvent.Tags["request_id"])
	})
}

// newTestSentryCollector creates a new [errcoll.SentryErrorCollector] for the
// given [sentry.Transport] for testing purposes.
func newTestSentryCollector(tb testing.TB, tr sentry.Transport) (c *errcoll.SentryErrorCollector) {
	tb.Helper()

	sentryClient, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       sentrytest.DSN,
		Transport: tr,
		Release:   version.Version(),
	})
	require.NoError(tb, err)

	return errcoll.NewSentryErrorCollector(sentryClient, slogutil.NewDiscardLogger())
}

// nonReportableError implements the [errcoll.SentryReportableError] interface
// for nonReportableError.
type nonReportableError struct{}

// type check
var _ errcoll.SentryReportableError = nonReportableError{}

// Error implements the [errcoll.SentryReportableError] interface.
func (nonReportableError) Error() (str string) { return "non_reportable_error" }

// IsSentryReportable implements the [errcoll.SentryReportableError] interface.
// It always returns false.
func (nonReportableError) IsSentryReportable() (ok bool) {
	return false
}
