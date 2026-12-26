package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// RemoteSource contains only operator-approved public download endpoints and trust policy.
// No evidence, credentials, request headers, upload method or executable arguments exist here.
type RemoteSource struct {
	Component       string            `json:"component"`
	MetadataURL     string            `json:"metadata_url"`
	SignatureURL    string            `json:"signature_url"`
	PayloadURL      string            `json:"payload_url"`
	PublicKey       ed25519.PublicKey `json:"public_key"`
	AllowedLicenses []string          `json:"allowed_licenses"`
}

type Download struct {
	Metadata  []byte
	Signature []byte
	Payload   []byte
	Verified  Metadata
}

// Fetcher authenticates bounded data downloads; it does not activate data or install executable code.
type Fetcher struct{ client *http.Client }

func ValidateRemote(source RemoteSource) error {
	if !componentID.MatchString(source.Component) || len(source.PublicKey) != ed25519.PublicKeySize || len(source.AllowedLicenses) == 0 || len(source.AllowedLicenses) > 32 {
		return errors.New("complete approved update source policy required")
	}
	for _, raw := range []string{source.MetadataURL, source.SignatureURL, source.PayloadURL} {
		if err := validDownloadURL(raw); err != nil {
			return err
		}
	}
	return nil
}

func NewFetcher() *Fetcher {
	transport := &http.Transport{Proxy: nil, DisableCompression: true, MaxConnsPerHost: 2, MaxIdleConns: 2, IdleConnTimeout: time.Second * 10, TLSHandshakeTimeout: time.Second * 10, ResponseHeaderTimeout: time.Second * 10, MaxResponseHeaderBytes: 32 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: publicDial}
	return &Fetcher{client: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 3 || len(via) == 0 {
			return errors.New("update redirect limit exceeded")
		}
		if err := validDownloadURL(request.URL.String()); err != nil {
			return err
		}
		if request.URL.Scheme != via[0].URL.Scheme || request.URL.Host != via[0].URL.Host {
			return errors.New("cross-origin update redirect rejected")
		}
		return nil
	}}}
}

func validDownloadURL(raw string) error {
	if len(raw) == 0 || len(raw) > 4096 || strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("invalid update URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("updates require an explicit HTTPS URL without credentials or fragments")
	}
	return nil
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "2001::/32", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}

// publicDial resolves once and dials a validated literal IP, closing DNS-rebinding/private-network paths.
func publicDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range addresses {
		if !publicAddress(ip) {
			continue
		}
		dialer := net.Dialer{Timeout: 10 * time.Second}
		connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return connection, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("no reachable public update address; private/local endpoints are forbidden")
}

func (f *Fetcher) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if err := validDownloadURL(raw); err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "guard-data-updater/1")
	response, err := f.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update endpoint returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > limit {
		return nil, errors.New("update response exceeds declared-size budget")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("update response exceeds streaming byte budget")
	}
	return data, nil
}

// Fetch authenticates metadata/license/sequence before fetching the payload, then verifies exact bytes.
func (f *Fetcher) Fetch(ctx context.Context, source RemoteSource, previous uint64, now time.Time) (Download, error) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	head, err := f.FetchMetadata(ctx, source, previous, now)
	if err != nil {
		return Download{}, err
	}
	return f.FetchPayload(ctx, source, head, previous, now.Add(time.Since(started)))
}

// FetchMetadata permits an up-to-date decision without downloading an unchanged database.
func (f *Fetcher) FetchMetadata(ctx context.Context, source RemoteSource, previous uint64, now time.Time) (Download, error) {
	var download Download
	started := time.Now()
	if f == nil || f.client == nil || !componentID.MatchString(source.Component) || len(source.PublicKey) != ed25519.PublicKeySize || len(source.AllowedLicenses) == 0 || len(source.AllowedLicenses) > 32 {
		return download, errors.New("complete approved update source policy required")
	}
	for _, raw := range []string{source.MetadataURL, source.SignatureURL, source.PayloadURL} {
		if err := validDownloadURL(raw); err != nil {
			return download, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	metadata, err := f.get(ctx, source.MetadataURL, 64<<10)
	if err != nil {
		return download, err
	}
	encoded, err := f.get(ctx, source.SignatureURL, 4096)
	if err != nil {
		return download, err
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return download, errors.New("invalid update signature encoding")
	}
	verified, err := VerifyMetadata(metadata, signature, source.PublicKey, source.Component, previous, now.Add(time.Since(started)))
	if err != nil {
		return download, err
	}
	allowed := false
	for _, license := range source.AllowedLicenses {
		if license == verified.License {
			allowed = true
		}
	}
	if !allowed {
		return download, errors.New("update license not approved for this source")
	}
	return Download{Metadata: metadata, Signature: signature, Verified: verified}, nil
}

// FetchPayload authenticates supplied bytes again rather than trusting a decoded header object.
func (f *Fetcher) FetchPayload(ctx context.Context, source RemoteSource, head Download, previous uint64, now time.Time) (Download, error) {
	started := time.Now()
	if f == nil || f.client == nil {
		return Download{}, errors.New("update transport unavailable")
	}
	verified, err := VerifyMetadata(head.Metadata, head.Signature, source.PublicKey, source.Component, previous, now)
	if err != nil {
		return Download{}, err
	}
	allowed := false
	for _, license := range source.AllowedLicenses {
		if license == verified.License {
			allowed = true
		}
	}
	if !allowed {
		return Download{}, errors.New("update license not approved for this source")
	}
	payload, err := f.get(ctx, source.PayloadURL, 32<<20)
	if err != nil {
		return Download{}, err
	}
	if _, err = Verify(head.Metadata, payload, head.Signature, source.PublicKey, source.Component, previous, now.Add(time.Since(started))); err != nil {
		return Download{}, err
	}
	return Download{Metadata: head.Metadata, Signature: head.Signature, Payload: payload, Verified: verified}, nil
}
