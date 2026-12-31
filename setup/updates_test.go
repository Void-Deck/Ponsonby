// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const updatesTestEndpoint = "https://api.github.com/repos/Void-Deck/Ponsonby/releases/latest"
const updatesTestTag = "v12.34.56"
const updatesTestInstallerLimit = 64 * 1024 * 1024
const updatesTestChecksumLimit = 1024

func TestCheckForUpdatesRequiresLocalAdmissionBeforeHTTP(t *testing.T) {
	metadata := updatesTestReleaseJSON(t, updatesTestRelease())
	transport := updatesTestRespondWith(http.StatusOK, metadata)
	directory := filepath.Join(t.TempDir(), "missing-installation")
	_, err := checkForUpdates(directory, transport)
	if err == nil {
		t.Error("a missing installation passed the update check")
	}
	if len(transport.requests) != 0 {
		t.Errorf("an unverified installation made release requests: %q", transport.requests)
	}
}

func TestStableReleaseUsesOnlyTheAnonymousMetadataRequest(t *testing.T) {
	start := time.Now()
	metadata := updatesTestReleaseJSON(t, updatesTestRelease())
	transport := &updatesTestTransport{
		respond: func(request *http.Request) (*http.Response, error) {
			if request.Body != nil && request.Body != http.NoBody {
				t.Error("the public release GET carried a request body")
			}
			for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
				if len(request.Header.Values(header)) != 0 {
					t.Errorf("the public release GET carried %s", header)
				}
			}
			deadline, hasDeadline := request.Context().Deadline()
			if !hasDeadline || deadline.Before(start.Add(9*time.Second)) || deadline.After(time.Now().Add(10*time.Second)) {
				t.Errorf("expected a 10-second HTTP deadline, got %v (present: %t)", deadline.Sub(start), hasDeadline)
			}
			return updatesTestResponse(http.StatusOK, metadata), nil
		},
	}
	t.Setenv("GH_TOKEN", "fictional-operator-token")
	t.Setenv("GITHUB_TOKEN", "fictional-github-token")
	tag, err := checkStableRelease(context.Background(), transport)
	if err != nil || tag != updatesTestTag {
		t.Fatalf("stable release = %q, %v, want %s", tag, err, updatesTestTag)
	}
	transport.assertSingleMetadataRequest(t)
}

func TestStableReleaseRejectsUnconfirmedReleaseMetadata(t *testing.T) {
	tests := []struct {
		name  string
		field string
		value any
	}{
		{"draft release", "draft", true},
		{"wrong draft flag type", "draft", 0},
		{"unknown draft flag", "draft", nil},
		{"prerelease flag", "prerelease", true},
		{"unknown prerelease flag", "prerelease", nil},
		{"prerelease tag", "tag_name", updatesTestTag + "-rc.1"},
		{"tag with build metadata", "tag_name", updatesTestTag + "+other"},
		{"incomplete tag", "tag_name", "v12.34"},
		{"tag with newline", "tag_name", updatesTestTag + "\n"},
		{"tag with path", "tag_name", updatesTestTag + "/elsewhere"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			release := updatesTestRelease()
			release[test.field] = test.value
			assertUpdatesTestRejected(t, updatesTestReleaseJSON(t, release))
		})
	}
	for _, field := range []string{"draft", "prerelease", "assets", "tag_name"} {
		t.Run("missing "+field, func(t *testing.T) {
			release := updatesTestRelease()
			delete(release, field)
			assertUpdatesTestRejected(t, updatesTestReleaseJSON(t, release))
		})
	}
}

func TestStableReleaseRequiresOneVerifiedUploadOfEachInstallerAsset(t *testing.T) {
	for _, requiredAsset := range []struct {
		index int
		name  string
		limit int
	}{
		{0, "ponsonby-setup", updatesTestInstallerLimit},
		{1, "SHA256SUMS", updatesTestChecksumLimit},
	} {
		t.Run(requiredAsset.name, func(t *testing.T) {
			for _, test := range []struct {
				name  string
				field string
				value any
			}{
				{"asset pending", "state", "new"},
				{"zero size", "size", 0},
				{"negative size", "size", -1},
				{"oversize", "size", requiredAsset.limit + 1},
				{"string size", "size", "82"},
				{"fractional size", "size", 82.5},
				{"missing digest", "digest", nil},
				{"truncated SHA-256", "digest", "sha256:" + strings.Repeat("b", 63)},
				{"wrong digest algorithm", "digest", "sha512:" + strings.Repeat("b", 64)},
				{"invalid hex digest", "digest", "sha256:" + strings.Repeat("z", 64)},
			} {
				t.Run(test.name, func(t *testing.T) {
					release := updatesTestRelease()
					assets := release["assets"].([]map[string]any)
					assets[requiredAsset.index][test.field] = test.value
					assertUpdatesTestRejected(t, updatesTestReleaseJSON(t, release))
				})
			}
		})
	}
	for _, test := range []struct {
		name string
		pick []int
	}{
		{"missing installer", []int{1}},
		{"missing checksum", []int{0}},
		{"duplicate installer", []int{0, 1, 0}},
		{"duplicate checksum", []int{0, 1, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			release := updatesTestRelease()
			assets := release["assets"].([]map[string]any)
			selection := make([]map[string]any, 0, len(test.pick))
			for _, index := range test.pick {
				selection = append(selection, assets[index])
			}
			release["assets"] = selection
			assertUpdatesTestRejected(t, updatesTestReleaseJSON(t, release))
		})
	}
}

func TestStableReleaseRequiresOneCompleteJSONBodyWithinTheLimit(t *testing.T) {
	metadata := updatesTestReleaseJSON(t, updatesTestRelease())
	const maxBody = 1024 * 1024
	for _, test := range []struct {
		name string
		body string
	}{
		{"truncated JSON", metadata[:len(metadata)-1]},
		{"extra JSON document", metadata + "\n{}"},
		{"oversized body with valid prefix", metadata + strings.Repeat(" ", maxBody-len(metadata)+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertUpdatesTestRejected(t, test.body)
		})
	}
	transport := updatesTestRespondWith(http.StatusOK, metadata+strings.Repeat(" ", maxBody-len(metadata)))
	tag, err := checkStableRelease(context.Background(), transport)
	if err != nil || tag != updatesTestTag {
		t.Fatalf("release body at the byte limit was not accepted: %q, %v", tag, err)
	}
	transport.assertSingleMetadataRequest(t)
}

func TestStableReleaseDoesNotFollowRedirects(t *testing.T) {
	for _, target := range []string{"/another-release", "https://download.example.invalid/release"} {
		t.Run(target, func(t *testing.T) {
			metadata := updatesTestReleaseJSON(t, updatesTestRelease())
			transport := &updatesTestTransport{
				respond: func(request *http.Request) (*http.Response, error) {
					if request.URL.String() != updatesTestEndpoint {
						return updatesTestResponse(http.StatusOK, metadata), nil
					}
					response := updatesTestResponse(http.StatusFound, metadata)
					response.Header.Set("Location", target)
					return response, nil
				},
			}
			tag, err := checkStableRelease(context.Background(), transport)
			if err == nil || tag != "" {
				t.Errorf("a redirect produced a release tag: %q, %v", tag, err)
			}
			transport.assertSingleMetadataRequest(t)
		})
	}
}

func TestStableReleaseRefusesUnavailableMetadataWithoutRetry(t *testing.T) {
	metadata := updatesTestReleaseJSON(t, updatesTestRelease())
	for _, code := range []int{http.StatusNotFound, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			transport := updatesTestRespondWith(code, metadata)
			tag, err := checkStableRelease(context.Background(), transport)
			if err == nil || tag != "" {
				t.Errorf("HTTP %d produced a release tag: %q, %v", code, tag, err)
			}
			transport.assertSingleMetadataRequest(t)
		})
	}
	transport := &updatesTestTransport{
		respond: func(*http.Request) (*http.Response, error) {
			return nil, errors.New("fixture network unavailable")
		},
	}
	tag, err := checkStableRelease(context.Background(), transport)
	if err == nil || tag != "" {
		t.Errorf("transport failure produced a release tag: %q, %v", tag, err)
	}
	transport.assertSingleMetadataRequest(t)
}

func updatesTestRelease() map[string]any {
	return map[string]any{
		"tag_name":   updatesTestTag,
		"draft":      false,
		"prerelease": false,
		"html_url":   "https://untrusted.example.invalid/claimed-release",
		"assets": []map[string]any{
			{
				"name":                 "ponsonby-setup",
				"state":                "uploaded",
				"size":                 updatesTestInstallerLimit,
				"digest":               "sha256:" + strings.Repeat("a", 64),
				"browser_download_url": "https://untrusted.example.invalid/installer",
			},
			{
				"name":                 "SHA256SUMS",
				"state":                "uploaded",
				"size":                 updatesTestChecksumLimit,
				"digest":               "sha256:" + strings.Repeat("b", 64),
				"browser_download_url": "https://untrusted.example.invalid/checksums",
			},
		},
	}
}

func updatesTestReleaseJSON(t *testing.T, release map[string]any) string {
	t.Helper()
	metadata, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	return string(metadata)
}

type updatesTestTransport struct {
	requests []string
	respond  func(*http.Request) (*http.Response, error)
}

func (transport *updatesTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.requests = append(transport.requests, request.Method+" "+request.URL.String())
	return transport.respond(request)
}

func (transport *updatesTestTransport) assertSingleMetadataRequest(t *testing.T) {
	t.Helper()
	if len(transport.requests) != 1 || transport.requests[0] != "GET "+updatesTestEndpoint {
		t.Errorf("release requests = %q, want one GET %s", transport.requests, updatesTestEndpoint)
	}
}

func updatesTestResponse(code int, metadata string) *http.Response {
	return &http.Response{
		StatusCode:    code,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(metadata)),
		ContentLength: -1,
	}
}

func updatesTestRespondWith(code int, metadata string) *updatesTestTransport {
	return &updatesTestTransport{
		respond: func(*http.Request) (*http.Response, error) {
			return updatesTestResponse(code, metadata), nil
		},
	}
}

func assertUpdatesTestRejected(t *testing.T, metadata string) {
	t.Helper()
	transport := updatesTestRespondWith(http.StatusOK, metadata)
	tag, err := checkStableRelease(context.Background(), transport)
	if err == nil || tag != "" {
		t.Errorf("invalid metadata produced a release tag: %q, %v", tag, err)
	}
	transport.assertSingleMetadataRequest(t)
}
