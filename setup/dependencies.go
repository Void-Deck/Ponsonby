// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Package installation belongs only to the interactive terminal. The host
// planner still checks the actual tools and Docker server independently.
type packageHost struct {
	osRelease string
	uid       int
	lookup    func(string) (string, error)
	run       func(*exec.Cmd) error
}

func localPackages() packageHost {
	release, _ := os.ReadFile("/etc/os-release")
	return packageHost{
		osRelease: string(release), uid: os.Geteuid(),
		lookup: exec.LookPath, run: (*exec.Cmd).Run,
	}
}

func (h packageHost) checkSetupTools(p setupPrompt) error {
	return h.ensure(p, "docker", "python3", "openssl")
}

func (h packageHost) missing(tools ...string) []string {
	var missing []string
	for _, tool := range tools {
		if _, err := h.lookup(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	return missing
}

// Read only literal fields. Never execute the release file or infer the
// distribution from ID_LIKE.
func (h packageHost) releaseField(field string) string {
	var result string
	found := false
	for line := range strings.Lines(h.osRelease) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || key != field {
			continue
		}
		if found {
			return ""
		}
		found = true
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		result = value
	}
	return result
}

// Offer the system package only on releases with a suitable default.
// The bundled host still verifies the actual interpreter before setup.
func (h packageHost) supportsPythonPackage(distribution string) bool {
	version := h.releaseField("VERSION_ID")
	if distribution == "ubuntu" {
		year, month, _ := strings.Cut(version, ".")
		if month != "04" && month != "10" {
			return false
		}
		version = year
	}
	major, err := strconv.ParseUint(version, 10, 16)
	if err != nil {
		return false
	}
	return (distribution == "debian" && major >= 12) || (distribution == "ubuntu" && major >= 24)
}

const (
	aptGet = "/usr/bin/apt-get"
	sudo   = "/usr/bin/sudo"
)

func (h packageHost) ensure(p setupPrompt, tools ...string) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	missing := h.missing(tools...)
	if len(missing) == 0 {
		return nil
	}
	var packages []string
	for _, tool := range missing {
		var name string
		switch tool {
		case "age", "age-keygen":
			name = "age"
		case "python3", "openssl":
			name = tool
		case "docker":
			return errors.New("Install Docker and its system-wide Compose plugin before running setup.")
		default:
			return errors.New("Install the required tools manually before continuing.")
		}
		if !slices.Contains(packages, name) {
			packages = append(packages, name)
		}
	}

	names := strings.Join(packages, " ")
	p.line("Missing tools: " + strings.Join(missing, ", "))
	distribution := h.releaseField("ID")
	if distribution != "debian" && distribution != "ubuntu" {
		return errors.New("Install the missing tools on this server and run setup again. Automatic installation needs Debian or Ubuntu with APT.")
	}
	if slices.Contains(packages, "python3") && !h.supportsPythonPackage(distribution) {
		return pythonRequired
	}
	if _, err := h.lookup(aptGet); err != nil {
		return fmt.Errorf("Could not find apt-get. Ask an administrator to install %s, then run setup again.", names)
	}
	authority := "as root"
	if h.uid != 0 {
		if _, err := h.lookup(sudo); err != nil {
			return fmt.Errorf("Could not find sudo. Ask an administrator to install %s, then run setup again.", names)
		}
		authority = "with sudo (no password prompt)"
	}
	description := fmt.Sprintf("APT will run %s to refresh package lists and install %s plus required dependencies. This may restart services. Packages stay installed if you cancel setup.", authority, names)
	if slices.Contains(packages, "python3") {
		description += " Setup needs Python 3.11 or newer. Choose No if your server offers an older version."
	}
	answer, err := p.choose("Install missing tools?", description, "no",
		[]setupChoice{{"No", "no"}, {"Install packages", "install"}})
	if err != nil && !errors.Is(err, errSetupCanceled) {
		return err
	}
	if err != nil || answer != "install" {
		return fmt.Errorf("Package installation canceled. Install %s before trying again.", names)
	}

	ctx, stop := signal.NotifyContext(p.ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	p.line("Refreshing APT package lists…")
	if err := h.apt(ctx, "-o", "APT::Update::Error-Mode=any", "update"); err != nil {
		return fmt.Errorf("Could not update APT package lists (%s). Check administrator access and package sources, or install %s manually.", packageFailure(err), names)
	}
	p.line("Installing packages: " + names)
	args := []string{"install", "--no-remove", "--no-upgrade", "--no-install-recommends", "-y"}
	if err := h.apt(ctx, append(args, packages...)...); err != nil {
		return fmt.Errorf("APT could not finish installing %s (%s). Check the packages on this server before trying again.", names, packageFailure(err))
	}
	remaining := h.missing(tools...)
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(remaining) != 0 {
		return fmt.Errorf("Still missing after installation: %s. Check the installation and your PATH.", strings.Join(remaining, ", "))
	}
	p.line("Found the missing commands.")
	return nil
}

// Package sources and child diagnostics can contain credentials.
func packageFailure(err error) string {
	var exit *exec.ExitError
	switch {
	case errors.Is(err, context.Canceled):
		return "interrupted, check for ongoing package changes before retrying"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out, check for ongoing package changes before retrying"
	case errors.As(err, &exit):
		return exit.ProcessState.String()
	default:
		return "command failed"
	}
}

func (h packageHost) apt(ctx context.Context, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	program := aptGet
	if h.uid != 0 {
		program = sudo
		args = append([]string{"-n", "--", aptGet}, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	// Give the direct child time to unwind. A package hook can outlive
	// apt-get or sudo, so cancellation never implies a clean rollback.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 30 * time.Second
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l"}
	err := h.run(cmd)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
