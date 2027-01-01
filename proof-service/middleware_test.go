package proofservice

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/btcq-org/qbtc/proof-service/config"
	"github.com/btcq-org/qbtc/proof-service/metrics"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"github.com/rs/zerolog"
)

func testMetrics() *metrics.Metrics { return metrics.NewMetrics() }

func post(e *echo.Echo) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/prove", nil))
	return rec
}

func TestConcurrencyMiddleware_ShedsLoadWhenFull(t *testing.T) {
	slots := make(chan struct{}, 1)
	release := make(chan struct{})
	entered := make(chan struct{})

	e := echo.New()
	e.POST("/prove", func(c echo.Context) error {
		close(entered)
		<-release
		return c.NoContent(http.StatusOK)
	}, concurrencyMiddleware(slots, testMetrics()))

	// First request occupies the only slot and blocks inside the handler.
	firstDone := make(chan int, 1)
	go func() {
		rec := post(e)
		firstDone <- rec.Code
	}()
	<-entered

	// Second request finds no free slot and must be shed immediately.
	rec := post(e)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while slot busy, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 503")
	}

	// Release the first request; its deferred cleanup must free the slot.
	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first request should have succeeded, got %d", code)
	}
	if len(slots) != 0 {
		t.Fatalf("slot not released: len(slots) = %d", len(slots))
	}
}

func TestConcurrencyMiddleware_ReleasesSlotOnPanic(t *testing.T) {
	slots := make(chan struct{}, 1)

	e := echo.New()
	e.Use(echomw.Recover()) // recover unwinds through the concurrency defer
	e.POST("/prove", func(echo.Context) error {
		panic("boom")
	}, concurrencyMiddleware(slots, testMetrics()))

	for i := 0; i < 3; i++ {
		rec := post(e)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("iteration %d: expected 500, got %d", i, rec.Code)
		}
	}
	if len(slots) != 0 {
		t.Fatalf("proving slot leaked after panic: len(slots) = %d", len(slots))
	}
}

// Exercise the slot accounting concurrently so -race can catch a data race.
func TestConcurrencyMiddleware_Race(t *testing.T) {
	slots := make(chan struct{}, 4)

	e := echo.New()
	e.POST("/prove", func(c echo.Context) error {
		return c.NoContent(http.StatusOK)
	}, concurrencyMiddleware(slots, testMetrics()))

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := post(e)
			if rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
				t.Errorf("unexpected status %d", rec.Code)
			}
		}()
	}
	wg.Wait()
}

func TestCORS(t *testing.T) {
	const allowed = "https://claim.example"
	request := func(cfg config.Config, method, origin string) *httptest.ResponseRecorder {
		svc := &Service{cfg: cfg, logger: zerolog.Nop(), metrics: testMetrics(), provingSem: make(chan struct{})}
		req := httptest.NewRequest(method, "/prove", nil)
		req.Header.Set(echo.HeaderOrigin, origin)
		if method == http.MethodOptions {
			req.Header.Set(echo.HeaderAccessControlRequestMethod, http.MethodPost)
		}
		rec := httptest.NewRecorder()
		svc.buildHandler().ServeHTTP(rec, req)
		return rec
	}
	withCORS := config.Config{CORSAllowedOrigins: []string{allowed}}

	// The preflight is answered by the CORS middleware: the proving slots
	// (none free here) are never reached.
	rec := request(withCORS, http.MethodOptions, allowed)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: expected 204, got %d", rec.Code)
	}
	if got := rec.Header().Get(echo.HeaderAccessControlAllowOrigin); got != allowed {
		t.Fatalf("preflight: allow-origin = %q, want %q", got, allowed)
	}

	// A refused request still carries the header, so the page can read the error.
	rec = request(withCORS, http.MethodPost, allowed)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("post: expected 503 with no free slot, got %d", rec.Code)
	}
	if got := rec.Header().Get(echo.HeaderAccessControlAllowOrigin); got != allowed {
		t.Fatalf("post: allow-origin = %q, want %q", got, allowed)
	}

	if got := request(withCORS, http.MethodPost, "https://other.example").Header().Get(echo.HeaderAccessControlAllowOrigin); got != "" {
		t.Fatalf("other origin: allow-origin = %q, want none", got)
	}
	if got := request(config.Config{}, http.MethodPost, allowed).Header().Get(echo.HeaderAccessControlAllowOrigin); got != "" {
		t.Fatalf("unset config: allow-origin = %q, want none", got)
	}
}
