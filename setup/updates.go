// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
)

const (
	stableReleaseAPI  = "https://api.github.com/repos/Void-Deck/Ponsonby/releases/latest"
	stableReleasePage = "https://github.com/Void-Deck/Ponsonby/releases/tag/"
	releaseLimit      = 1024 * 1024
	releaseTimeout    = 10 * time.Second
)

var (
	stableReleaseTag        = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}$`)
	releaseAssetDigest      = regexp.MustCompile(`^` + sha256DigestPattern + `$`)
	unverifiedStableRelease = errors.New("Could not verify stable release metadata. Check the Ponsonby releases page and try again.")
	unreadyReleaseAssets    = errors.New("Could not verify both installer assets. Check the Ponsonby releases page for a complete release.")
)

type updateReport struct {
	Status           string `json:"status"`
	ReleaseTag       string `json:"releaseTag"`
	ReleaseURL       string `json:"releaseURL"`
	CurrentImage     string `json:"currentImage"`
	InstallerImage   string `json:"installerImage"`
	MatchesInstaller bool   `json:"matchesInstaller"`
}

func checkForUpdates(directory string, transport http.RoundTripper) (updateReport, error) {
	installation, err := checkInstallation("status", directory)
	if err != nil {
		return updateReport{}, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	tag, err := checkStableRelease(ctx, transport)
	if err != nil {
		return updateReport{}, &installationProblem{Status: "error", Check: "release", Message: err.Error()}
	}
	return updateReport{
		Status: "checked", ReleaseTag: tag, ReleaseURL: stableReleasePage + tag,
		CurrentImage: installation.CurrentImage, InstallerImage: installation.InstallerImage,
		MatchesInstaller: installation.MatchesInstaller,
	}, nil
}

func checkStableRelease(ctx context.Context, transport http.RoundTripper) (string, error) {
	if transport == nil {
		// Contact GitHub directly, without ambient proxies or reusable connections.
		transport = &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 * 1024}
	}
	client := http.Client{
		Transport: transport,
		Timeout:   releaseTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, stableReleaseAPI, nil)
	if err != nil {
		return "", unverifiedStableRelease
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "Ponsonby-Setup")
	response, err := client.Do(request)
	if err != nil {
		return "", releaseConnectionProblem(err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests:
		return "", errors.New("GitHub refused the anonymous release check. Wait and try again or check the Ponsonby releases page.")
	case http.StatusNotFound:
		return "", errors.New("GitHub did not return a stable Ponsonby release. Check the Ponsonby releases page.")
	default:
		return "", errors.New("GitHub returned an unexpected release response. Check the Ponsonby releases page and try again.")
	}
	if response.ContentLength > releaseLimit {
		return "", unverifiedStableRelease
	}
	metadata, err := io.ReadAll(io.LimitReader(response.Body, releaseLimit+1))
	if err != nil {
		return "", releaseConnectionProblem(err)
	}
	if len(metadata) > releaseLimit {
		return "", unverifiedStableRelease
	}
	return stableTagWithInstaller(metadata)
}

func releaseConnectionProblem(err error) error {
	var networkErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return errors.New("Update check canceled. Choose Check for updates to try again.")
	case errors.As(err, &networkErr) && networkErr.Timeout():
		return errors.New("The GitHub release check timed out. Check connectivity and try again.")
	default:
		return errors.New("Could not read GitHub release metadata. Check HTTPS connectivity to api.github.com and try again.")
	}
}

func stableTagWithInstaller(metadata []byte) (string, error) {
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      *bool  `json:"draft"`
		Prerelease *bool  `json:"prerelease"`
		Assets     []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(metadata, &release); err != nil {
		return "", unverifiedStableRelease
	}
	if len(release.Tag) > 64 || !stableReleaseTag.MatchString(release.Tag) ||
		release.Draft == nil || *release.Draft || release.Prerelease == nil || *release.Prerelease {
		return "", unverifiedStableRelease
	}

	// Match the published asset checks in install.sh, without fetching the assets.
	limits := map[string]int64{"ponsonby-setup": 64 * 1024 * 1024, "SHA256SUMS": 1024}
	seen := make(map[string]bool, len(limits))
	for _, asset := range release.Assets {
		limit, required := limits[asset.Name]
		if !required {
			continue
		}
		if seen[asset.Name] || asset.State != "uploaded" || asset.Size <= 0 || asset.Size > limit ||
			!releaseAssetDigest.MatchString(asset.Digest) {
			return "", unreadyReleaseAssets
		}
		seen[asset.Name] = true
	}
	if len(seen) != len(limits) {
		return "", unreadyReleaseAssets
	}
	return release.Tag, nil
}
