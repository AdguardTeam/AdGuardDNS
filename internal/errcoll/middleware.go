package errcoll

import (
	"net/http"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/netutil/httputil"
)

// Middleware is the error collection middleware that wraps an HTTP handler and
// collects errors using the provided error collector.
type Middleware struct {
	errColl InterfaceHTTP
}

// NewMiddleware creates a new error collection middleware with the given error
// collector.  errColl must not be nil.
func NewMiddleware(errColl InterfaceHTTP) (m *Middleware) {
	return &Middleware{
		errColl: errColl,
	}
}

// type check
var _ httputil.Middleware = (*Middleware)(nil)

// Wrap implements the [httputil.Middleware] interface for *Middleware.  It
// wraps the given HTTP handler with the error collection middleware.
func (m *Middleware) Wrap(next http.Handler) (h http.Handler) {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v != nil {
				m.errColl.CollectRequest(r.Context(), errors.FromRecovered(v), w, r)
				panic(v)
			}
		}()

		next.ServeHTTP(w, r)
	})
}
