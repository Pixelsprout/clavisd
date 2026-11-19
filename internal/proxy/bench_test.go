package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clavisd/internal/crypto"
	"clavisd/internal/prompt"
	"clavisd/internal/store"
)

// Run every benchmark with:
//
//	go test ./internal/proxy -run '^$' -bench . -benchmem
//
// They use temp databases only.

// quiet drops the per-request log line, which would dominate the measurement.
func quiet(b *testing.B) {
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	b.Cleanup(func() { slog.SetDefault(logger) })
}

// get sends one request through client and reads the whole response.
func get(b *testing.B, client *http.Client, url, stub string) {
	req, err := http.NewRequestWithContext(b.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		b.Error(err)
		return
	}
	if stub != "" {
		req.Header.Set("Authorization", "Bearer "+stub)
	}
	resp, err := client.Do(req)
	if err != nil {
		b.Error(err)
		return
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		b.Error(err)
	}
	if err := resp.Body.Close(); err != nil {
		b.Error(err)
	}
	if resp.StatusCode != http.StatusOK {
		b.Errorf("status = %d", resp.StatusCode)
	}
}

// BenchmarkProxyParallel sends real requests through the whole proxy from many
// clients at once. With a stub, every request also writes an audit entry.
func BenchmarkProxyParallel(b *testing.B) {
	quiet(b)
	for _, clients := range []int{1, 100, 1000} {
		for _, withStub := range []bool{false, true} {
			b.Run(fmt.Sprintf("clients=%d/stub=%t", clients, withStub), func(b *testing.B) {
				f := newFixture(b, prompt.AllowSession)
				f.client.Transport.(*http.Transport).MaxIdleConnsPerHost = clients
				f.proxy.Transport.MaxIdleConnsPerHost = clients
				stub := ""
				if withStub {
					stub = f.stub
				}

				// Warm-up: each client holds one request open, so each gets its own
				// connection. Opening them all in the timed part would measure the
				// OS accept queue instead of the proxy.
				var holding atomic.Int64
				release := make(chan struct{})
				f.bound.Config.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					if r.URL.RawQuery == "warmup" {
						holding.Add(1)
						<-release
					}
				})
				var wg sync.WaitGroup
				for range clients {
					wg.Go(func() { get(b, f.client, f.bound.URL+"/?warmup", "") })
					time.Sleep(time.Millisecond)
				}
				for deadline := time.Now().Add(30 * time.Second); holding.Load() < int64(clients); {
					if time.Now().After(deadline) {
						b.Fatalf("only %d of %d clients connected", holding.Load(), clients)
					}
					time.Sleep(10 * time.Millisecond)
				}
				close(release)
				wg.Wait()

				var sent atomic.Int64
				b.ResetTimer()
				for range clients {
					wg.Go(func() {
						for sent.Add(1) <= int64(b.N) {
							get(b, f.client, f.bound.URL, stub)
						}
					})
				}
				wg.Wait()
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// BenchmarkProxyDownload streams one large response, as a git clone does.
// A proxy that buffered the body would show its size in B/op.
func BenchmarkProxyDownload(b *testing.B) {
	quiet(b)
	const size = 256 << 20
	for _, route := range []string{"direct", "clavis"} {
		b.Run(route, func(b *testing.B) {
			f := newFixture(b, prompt.AllowSession)
			f.bound.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if _, err := io.CopyN(w, zeros{}, size); err != nil {
					b.Error(err)
				}
			})
			client := f.client
			if route == "direct" {
				client = f.bound.Client()
			}
			b.SetBytes(size)
			for b.Loop() {
				get(b, client, f.bound.URL, "")
			}
		})
	}
}

// BenchmarkHandle measures the proxy's decision for one request, without the network.
func BenchmarkHandle(b *testing.B) {
	quiet(b)
	for _, secrets := range []int{4, 100} {
		for _, withStub := range []bool{false, true} {
			b.Run(fmt.Sprintf("secrets=%d/stub=%t", secrets, withStub), func(b *testing.B) {
				ctx := b.Context()
				path := filepath.Join(b.TempDir(), "clavis.db")
				meta := store.Meta{
					Backend: store.BackendPassphrase, KDFSalt: []byte("salt"), WrappedDBEK: []byte("dbek"),
					CACert: []byte("cert"), CAKey: []byte("key"),
				}
				if err := store.Create(ctx, path, meta); err != nil {
					b.Fatal(err)
				}
				st, err := store.Open(path)
				if err != nil {
					b.Fatal(err)
				}
				b.Cleanup(func() {
					if err := st.Close(); err != nil {
						b.Error(err)
					}
				})
				key := make([]byte, crypto.KeySize)
				var stub string
				for i := range secrets {
					if stub, err = st.AddSecret(ctx, key, fmt.Sprintf("secret-%d", i), []string{"api.example.com"}, []byte("token")); err != nil {
						b.Fatal(err)
					}
				}
				p := &Proxy{
					Store: st, DBEK: key, AuditKey: key,
					Ask: func(context.Context, prompt.Request) (prompt.Decision, error) { return prompt.AllowSession, nil },
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://api.example.com/v1/responses", http.NoBody)
				req.Header.Set("User-Agent", "opencode/1.0")
				req.Header.Set("Accept", "text/event-stream")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept-Encoding", "gzip, br")
				for b.Loop() {
					if withStub {
						req.Header.Set("Authorization", "Bearer "+stub)
					}
					if resp := p.handle(req); resp != nil {
						if err := resp.Body.Close(); err != nil {
							b.Error(err)
						}
						b.Fatalf("blocked with status %d", resp.StatusCode)
					}
				}
			})
		}
	}
}
