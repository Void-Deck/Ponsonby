// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
)

const assistantCallback = "https://chatgpt.com/connector_platform_oauth_redirect"

var permissionChoices = []setupChoice{
	{"List inbox messages", "listing"},
	{"Read message text", "body"},
	{"Read inbox previews", "preview"},
	{"Search inbox fields", "search"},
	{"Search full inbox messages", "full_text"},
	{"Change read status", "read_state"},
	{"Access the archive folder", "archive"},
	{"Read drafts", "draft_read"},
	{"Write drafts", "draft_write"},
	{"Read calendar availability", "availability"},
	{"Read appointment details", "details"},
	{"Read appointment locations", "location"},
	{"Edit appointments", "calendar_write"},
	{"Create calendars", "create_calendar"},
	{"Read tasks", "task_read"},
	{"Edit tasks", "task_write"},
	{"Delete tasks", "task_delete"},
	{"Permit unrestricted DAV history", "history_unlimited"},
}

type terminalEnrollment struct {
	mailcow, redirect, permissions string
	archive, drafts, zone          string
	credentialsFile                string
}

type mailcowCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type enrollmentInput struct {
	Config       Config              `json:"config"`
	Limits       map[string]any      `json:"limits"`
	Registration *mailcowCredentials `json:"registration,omitempty"`
}

func (input terminalEnrollment) limits() (map[string]any, error) {
	limits := map[string]any{
		"mailcow": input.mailcow, "redirect": input.redirect,
		"archive_path": input.archive, "draft_path": input.drafts, "zone": input.zone,
	}
	if input.permissions == "" {
		return limits, nil
	}
	for name := range strings.SplitSeq(input.permissions, ",") {
		name = strings.TrimSpace(name)
		known := false
		for _, choice := range permissionChoices {
			if name == choice.value {
				known = true
				break
			}
		}
		if _, duplicate := limits[name]; !known || duplicate {
			return nil, errors.New("Choose each permission once using its listed name.")
		}
		limits[name] = true
	}
	return limits, nil
}

func (p setupPrompt) enrollment(input *terminalEnrollment) error {
	p = p.stage("Installation limits")
	if err := p.fields(
		setupInput{"Mailcow certificate name", "Use the DNS name on Mailcow’s IMAPS and HTTPS certificates.", &input.mailcow, false},
		setupInput{"Assistant callback", "Use the exact HTTPS redirect URI registered by your assistant.", &input.redirect, false},
	); err != nil {
		return err
	}
	names := make([]string, 0, len(permissionChoices))
	for _, permission := range permissionChoices {
		names = append(names, permission.value)
	}
	help := "Available permissions for mailbox holders: " + strings.Join(names, ", ") + "."
	permissions := p
	description := help
	if !permissions.plain {
		// Count the wrapped list when deciding whether to enter the alternate screen.
		permissions.summary = help
		description = ""
	}
	if err := permissions.fields(setupInput{"Allowed permissions (comma-separated, optional)",
		description, &input.permissions, true}); err != nil {
		return err
	}
	limits, err := input.limits()
	var fields []setupInput
	if err == nil {
		if limits["archive"] == true {
			fields = append(fields, setupInput{"Archive folder", "Use the exact dedicated IMAP folder path.", &input.archive, false})
		}
		if limits["draft_read"] == true || limits["draft_write"] == true {
			fields = append(fields, setupInput{"Drafts folder", "Use the exact IMAP drafts folder path.", &input.drafts, false})
		}
		if limits["availability"] == true || limits["details"] == true || limits["task_read"] == true {
			fields = append(fields, setupInput{"Calendar and task time zone", "Use an IANA time zone such as America/Los_Angeles.", &input.zone, false})
		}
	}
	fields = append(fields, setupInput{"Private assistant credentials file",
		"Use an unused absolute file in an existing private directory with mode 0700.", &input.credentialsFile, false})
	return p.fields(fields...)
}

func (input terminalEnrollment) plan(config Config) (Plan, error) {
	var plan Plan
	if !filepath.IsAbs(input.credentialsFile) || strings.HasSuffix(input.credentialsFile, "/") {
		return plan, errors.New("Choose an unused absolute credentials file in an existing private directory with mode 0700.")
	}
	limits, err := input.limits()
	if err != nil {
		return plan, err
	}
	data, err := json.Marshal(enrollmentInput{Config: config, Limits: limits})
	if err != nil {
		return plan, errors.New("Could not prepare the installation settings.")
	}
	err = runHost([]string{"terminal-plan"}, data, &plan)
	return plan, err
}

func (p setupPrompt) installEnrollment(input terminalEnrollment, plan Plan) error {
	if err := disableEnrollmentCoreDumps(); err != nil {
		return err
	}
	stop := hostSignals()
	defer signal.Stop(stop)
	p.line("Register the Mailcow client with this exact callback before entering its credentials.")
	p.line(plan.Enrollment.MailcowCallback)
	p.line("Your entries are hidden. Press Ctrl+C to cancel setup.")
	credentials, err := p.readMailcowCredentials(stop)
	if err != nil {
		return err
	}
	limits, err := input.limits()
	if err != nil {
		return err
	}
	data, err := json.Marshal(enrollmentInput{Config: plan.Config, Limits: limits, Registration: &credentials})
	if err != nil {
		return errors.New("Could not prepare the private registration.")
	}
	defer clear(data)
	return runHostWithSignals([]string{"terminal-install", "--approve", plan.Approval,
		"--credentials-file", input.credentialsFile}, data, nil, stop)
}

func (p setupPrompt) readMailcowCredentials(stop <-chan os.Signal) (mailcowCredentials, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return mailcowCredentials{}, errors.New("Setup could not hide input on this terminal.")
	}
	defer term.Restore(fd, state)

	// Raw mode reports terminal Ctrl+C as a key. Restore terminal state on a
	// separately delivered signal too, even when input has stopped.
	answer := make(chan mailcowCredentials, 1)
	go func() {
		defer close(answer)
		terminal := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{p.input, os.Stdout}, "")
		clientID, err := terminal.ReadPassword("Mailcow OAuth client ID > ")
		if err != nil {
			return
		}
		clientSecret, err := terminal.ReadPassword("Mailcow OAuth client secret > ")
		if err != nil {
			return
		}
		answer <- mailcowCredentials{ClientID: clientID, ClientSecret: clientSecret}
	}()
	select {
	case <-stop:
		return mailcowCredentials{}, errSetupCanceled
	case result, ok := <-answer:
		if !ok {
			return mailcowCredentials{}, errSetupCanceled
		}
		return result, nil
	}
}

func disableEnrollmentCoreDumps() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return errors.New("Could not protect enrollment from process core dumps.")
	}
	return nil
}
