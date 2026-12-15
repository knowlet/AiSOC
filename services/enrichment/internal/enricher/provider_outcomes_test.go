package enricher

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestFanOutReportsProviderFailuresWithoutInventingEvidence(t *testing.T) {
	const secret = "vendor-secret-placeholder"
	failed := func() (*EnrichmentResult, error) { return nil, errors.New(secret) }
	skipped := func() (*EnrichmentResult, error) { return nil, nil }
	good := func() (*EnrichmentResult, error) {
		return &EnrichmentResult{
			IOCType:   IOCTypeDomain,
			Value:     "example.com",
			RiskScore: 25,
			Sources:   []EnrichmentSource{{Name: "configured-provider"}},
		}, nil
	}
	result := runFanOut(context.Background(), IOCTypeDomain, "example.com", []fanOutTask{
		{"virustotal", failed}, {"unconfigured", skipped}, {"configured-provider", good}, {"another-provider", failed},
	})
	want := []string{"another-provider: lookup failed", "virustotal: lookup failed"}
	if !slices.Equal(result.EnrichmentErrors, want) {
		t.Fatalf("errors = %v, want %v", result.EnrichmentErrors, want)
	}
	if len(result.Sources) != 1 || result.Sources[0].Name != "configured-provider" || result.RiskScore != 25 {
		t.Fatalf("successful evidence was altered: %+v", result)
	}
}

func TestFanOutAllFailedIsNotAnUnconfiguredResult(t *testing.T) {
	result := runFanOut(context.Background(), IOCTypeIP, "192.0.2.1", []fanOutTask{
		{"virustotal", func() (*EnrichmentResult, error) { return nil, errors.New("upstream unavailable") }},
	})
	if len(result.Sources) != 0 || !slices.Equal(result.EnrichmentErrors, []string{"virustotal: lookup failed"}) {
		t.Fatalf("failed lookup lost its outcome: %+v", result)
	}
	disabled := runFanOut(context.Background(), IOCTypeIP, "192.0.2.1", []fanOutTask{
		{"virustotal", func() (*EnrichmentResult, error) { return nil, nil }},
	})
	if len(disabled.Sources) != 0 || len(disabled.EnrichmentErrors) != 0 {
		t.Fatalf("unconfigured provider should remain a no-op: %+v", disabled)
	}
}

type vtOutcomeTransport func(*http.Request) (*http.Response, error)

func (f vtOutcomeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestVirusTotalURLUsesUnpaddedBase64URLID(t *testing.T) {
	const rawURL = "https://example.com/a?x=1&y=2"
	const wantPath = "/api/v3/urls/aHR0cHM6Ly9leGFtcGxlLmNvbS9hP3g9MSZ5PTI"
	client := NewVirusTotalClient("test-key")
	client.httpClient.Transport = vtOutcomeTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != wantPath || req.URL.RawQuery != "" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		if req.Header.Get("x-apikey") != "test-key" {
			t.Fatal("credential header missing")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"data":{"attributes":{"last_analysis_stats":{"harmless":10,"malicious":1}}}}`)),
		}, nil
	})
	result, err := client.EnrichURL(context.Background(), rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if result.Value != rawURL || len(result.Sources) != 1 || result.Sources[0].Name != "virustotal" || result.Sources[0].Cached {
		t.Fatalf("unexpected URL lookup result: %+v", result)
	}
}
