package errcoll_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdguardTeam/AdGuardDNS/internal/agdtest"
	"github.com/AdguardTeam/AdGuardDNS/internal/errcoll"
	"github.com/AdguardTeam/golibs/netutil/httputil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMiddleware_Wrap(t *testing.T) {
	t.Parallel()

	const panicValue = "panic value"

	require.True(t, t.Run("no_panic", func(t *testing.T) {
		t.Parallel()

		next := httputil.HealthCheckHandler

		errColl, _, _ := newTestErrColl(t)

		hdlr, req := newHandlerAndRequest(t, next, errColl)
		assert.NotPanics(t, func() {
			hdlr.ServeHTTP(httptest.NewRecorder(), req)
		})
	}))

	require.True(t, t.Run("panic", func(t *testing.T) {
		t.Parallel()

		next := httputil.PanicHandler(panicValue)

		errColl, errChan, reqChan := newTestErrColl(t)

		hdlr, req := newHandlerAndRequest(t, next, errColl)
		assert.PanicsWithValue(t, panicValue, func() {
			hdlr.ServeHTTP(httptest.NewRecorder(), req)
		})

		gotErr, ok := testutil.RequireReceive(t, errChan, testTimeout)
		require.True(t, ok)

		gotReq, ok := testutil.RequireReceive(t, reqChan, testTimeout)
		require.True(t, ok)

		wantErrMsg := fmt.Sprintf("recovered: %s", panicValue)
		testutil.AssertErrorMsg(t, wantErrMsg, gotErr)
		assert.Same(t, req, gotReq)
	}))
}

// newHandlerAndRequest initializes an HTTP handler wrapped with the error
// collector middleware and creates a corresponding HTTP request.  next and
// errColl must not be nil.
func newHandlerAndRequest(
	tb testing.TB,
	next http.Handler,
	errColl errcoll.InterfaceHTTP,
) (h http.Handler, req *http.Request) {
	tb.Helper()

	const reqPath = "/test/path"

	mw := errcoll.NewMiddleware(errColl)
	h = mw.Wrap(next)

	ctx := testutil.ContextWithTimeout(tb, testTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqPath, http.NoBody)
	require.NoError(tb, err)

	return h, req
}

// newTestErrColl creates a new test error collector along with channels to
// capture errors and requests.
func newTestErrColl(
	tb testing.TB,
) (errColl *agdtest.ErrorCollector, errChan <-chan error, reqChan <-chan *http.Request) {
	tb.Helper()

	errCh := make(chan error, 1)
	reqCh := make(chan *http.Request, 1)

	errColl = &agdtest.ErrorCollector{
		OnCollect: func(ctx context.Context, err error) {
			panic(testutil.UnexpectedCall(ctx, err))
		},
		OnCollectRequest: func(
			_ context.Context,
			err error,
			_ http.ResponseWriter,
			req *http.Request,
		) {
			pt := testutil.NewPanicT(tb)

			testutil.RequireSend(pt, errCh, err, testTimeout)
			testutil.RequireSend(pt, reqCh, req, testTimeout)
		},
	}

	return errColl, errCh, reqCh
}
