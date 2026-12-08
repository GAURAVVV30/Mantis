package intelacq

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultMITREEnterpriseURL is the official MITRE ATT&CK STIX 2.1 Enterprise bundle URL.
	DefaultMITREEnterpriseURL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
	// MalwareBazaarAPIEndpoint is the official MalwareBazaar v1 metadata API endpoint.
	MalwareBazaarAPIEndpoint = "https://mb-api.abuse.ch/api/v1/"
	// ThreatFoxAPIEndpoint is the official ThreatFox v1 IOC API endpoint.
	ThreatFoxAPIEndpoint = "https://threatfox-api.abuse.ch/api/v1/"
)

var (
	ErrAuthFailed  = errors.New("upstream authentication failed")
	ErrRateLimited = errors.New("upstream rate limit exceeded")
)

// HTTPClientConfig configures bounded, TLS-verified acquisition with retry/backoff.
type HTTPClientConfig struct {
	Timeout    time.Duration
	MaxRetries int
	MaxBytes   int64
}

func newSecureHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

// FetchWithRetry performs a bounded GET with TLS >= 1.2 and exponential backoff on 429/5xx.
func FetchWithRetry(ctx context.Context, rawURL string, cfg HTTPClientConfig) ([]byte, error) {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	client := newSecureHTTPClient(cfg.Timeout)
	attempts := cfg.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	var lastErr error
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			sleepBackoff(ctx, i)
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBytes))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return body, rErr
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("%w: HTTP %d", ErrAuthFailed, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("%w: HTTP %d", ErrRateLimited, resp.StatusCode)
			sleepBackoff(ctx, i)
			continue
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil, lastErr
}

// AcquireMITRECTI downloads and ingests a MITRE ATT&CK STIX 2.1 bundle atomically.
func AcquireMITRECTI(ctx context.Context, store *Store, sourceURL, version string, cfg HTTPClientConfig) (AcquisitionManifest, []NormalizedKnowledgeRecord, error) {
	if strings.TrimSpace(sourceURL) == "" {
		sourceURL = DefaultMITREEnterpriseURL
	}
	raw, err := FetchWithRetry(ctx, sourceURL, cfg)
	if err != nil {
		return AcquisitionManifest{}, nil, err
	}
	recs, err := ParseMITRECTIBundle(raw, sourceURL, version, time.Now().UTC())
	if err != nil {
		return AcquisitionManifest{}, nil, err
	}
	m, err := store.SaveRecords(SourceMITRECTI, sourceURL, recs, nil)
	return m, recs, err
}

// QueryAbuseCHWithRetry executes an authenticated metadata-only POST against MalwareBazaar or ThreatFox.
// Credentials are never logged, printed, or persisted.
func QueryAbuseCHWithRetry(ctx context.Context, endpoint, apiKey string, body any, cfg HTTPClientConfig) ([]byte, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("API key not configured (optional enrichment skipped)")
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 16 << 20
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	client := newSecureHTTPClient(cfg.Timeout)
	attempts := cfg.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	var lastErr error
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Auth-Key", apiKey)

		resp, err := client.Do(req)
		if err != nil {
			lastErr = errors.New(RedactSecret(err.Error(), apiKey))
			sleepBackoff(ctx, i)
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBytes))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return raw, rErr
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("%w: HTTP %d", ErrAuthFailed, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("%w: HTTP %d", ErrRateLimited, resp.StatusCode)
			sleepBackoff(ctx, i)
			continue
		}
		return nil, fmt.Errorf("upstream HTTP %d", resp.StatusCode)
	}
	return nil, lastErr
}

// RedactSecret ensures API keys never appear in errors or logs.
func RedactSecret(msg, secret string) string {
	if strings.TrimSpace(secret) == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, "[REDACTED]")
}

func sleepBackoff(ctx context.Context, attempt int) {
	d := time.Duration(100*(1<<attempt)) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
