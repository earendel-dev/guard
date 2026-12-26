package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fetchFixture struct {
	source      RemoteSource
	fetcher     *Fetcher
	payloadHits *atomic.Int32
}

func makeFetchFixture(t *testing.T, kind string) fetchFixture {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	payload := []byte("reviewed offline data")
	sum := sha256.Sum256(payload)
	expires := time.Now().Add(time.Hour)
	if kind == "expired" {
		expires = time.Now().Add(-time.Second)
	}
	metadata, _ := json.Marshal(Metadata{Schema: 1, Sequence: 2, Component: "iocs", License: "CC0-1.0", SHA256: fmt.Sprintf("%x", sum), Expires: expires})
	signature := ed25519.Sign(key, metadata)
	if kind == "signature" {
		signature[0] ^= 1
	}
	if kind == "hash" {
		payload = []byte("modified data")
	}
	hits := &atomic.Int32{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength > 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected updater request or credentials")
		}
		switch r.URL.Path {
		case "/metadata":
			w.Write(metadata)
		case "/signature":
			fmt.Fprint(w, base64.StdEncoding.EncodeToString(signature))
		case "/payload":
			hits.Add(1)
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	fetcher := NewFetcher()
	// Only the test transport bypasses the production public-address dialer; all redirect/policy logic remains.
	fetcher.client.Transport = server.Client().Transport
	source := RemoteSource{Component: "iocs", PublicKey: pub, MetadataURL: server.URL + "/metadata", SignatureURL: server.URL + "/signature", PayloadURL: server.URL + "/payload", AllowedLicenses: []string{"CC0-1.0"}}
	if kind == "license" {
		source.AllowedLicenses = []string{"GPL-2.0-only"}
	}
	return fetchFixture{source, fetcher, hits}
}

func TestFetchVerifiesBeforePayloadAndRejectsTampering(t *testing.T) {
	for _, kind := range []string{"valid", "signature", "license", "expired", "rollback", "hash"} {
		t.Run(kind, func(t *testing.T) {
			fixture := makeFetchFixture(t, kind)
			previous := uint64(1)
			if kind == "rollback" {
				previous = 2
			}
			download, err := fixture.fetcher.Fetch(context.Background(), fixture.source, previous, time.Now())
			if kind == "valid" {
				if err != nil || download.Verified.Sequence != 2 || string(download.Payload) != "reviewed offline data" {
					t.Fatal(download, err)
				}
				return
			}
			if err == nil {
				t.Fatal("unacceptable update downloaded", kind)
			}
			if kind != "hash" && fixture.payloadHits.Load() != 0 {
				t.Fatal("payload fetched before metadata policy accepted", kind)
			}
			if kind == "rollback" && !errors.Is(err, ErrRollback) {
				t.Fatal(err)
			}
		})
	}
}

func TestFetchRejectsPrivateEndpointsAndUnsafeURLs(t *testing.T) {
	for _, raw := range []string{"http://example.com/a", "file:///etc/passwd", "https://user:pass@example.com/a", "https://example.com/a#fragment", "https:///missing"} {
		if validDownloadURL(raw) == nil {
			t.Fatal("unsafe update URL accepted", raw)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "::1", "::ffff:127.0.0.1", "fd00::1", "64:ff9b::7f00:1", "2002:7f00:1::"} {
		if publicAddress(netip.MustParseAddr(ip)) {
			t.Fatal("private/translated endpoint accepted", ip)
		}
	}
	fixture := makeFetchFixture(t, "valid")
	production := NewFetcher()
	production.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = fixture.fetcher.client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	if _, err := production.Fetch(context.Background(), fixture.source, 0, time.Now()); err == nil {
		t.Fatal("production updater reached loopback endpoint")
	}
	if fixture.payloadHits.Load() != 0 {
		t.Fatal("private payload endpoint reached")
	}
}

func TestFetchRejectsCrossOriginRedirectAndOversizedMetadata(t *testing.T) {
	fixture := makeFetchFixture(t, "valid")
	otherHits := atomic.Int32{}
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherHits.Add(1) }))
	defer other.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		fmt.Fprint(w, strings.Repeat("x", (64<<10)+1))
	}))
	defer server.Close()
	fixture.fetcher.client.Transport = server.Client().Transport
	fixture.source.MetadataURL = server.URL + "/redirect"
	if _, err := fixture.fetcher.Fetch(context.Background(), fixture.source, 0, time.Now()); err == nil {
		t.Fatal("cross-origin redirect accepted")
	}
	if otherHits.Load() != 0 {
		t.Fatal("redirected server contacted")
	}
	fixture.source.MetadataURL = server.URL + "/oversize"
	if _, err := fixture.fetcher.Fetch(context.Background(), fixture.source, 0, time.Now()); err == nil {
		t.Fatal("oversized metadata accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.fetcher.Fetch(ctx, fixture.source, 0, time.Now()); err == nil {
		t.Fatal("cancelled update succeeded")
	}
}
