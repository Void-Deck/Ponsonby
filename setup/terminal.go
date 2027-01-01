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

type terminalEnrollment struct {
	mailcow, redirect, zone, credentialsFile string
	historyUnlimited                         bool
}

type calendarSettings struct {
	HistoryUnlimited bool   `json:"history_unlimited"`
	Zone             string `json:"zone"`
}

type serverSettings struct {
	Mailcow  string `json:"mailcow"`
	Redirect string `json:"redirect"`
	calendarSettings
}

type mailcowCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type enrollmentInput struct {
	Config       Config              `json:"config"`
	Limits       serverSettings      `json:"limits"`
	Registration *mailcowCredentials `json:"registration,omitempty"`
}

func (input terminalEnrollment) settings() serverSettings {
	return serverSettings{
		Mailcow: input.mailcow, Redirect: input.redirect,
		calendarSettings: calendarSettings{HistoryUnlimited: input.historyUnlimited, Zone: input.zone},
	}
}

func (p setupPrompt) enrollment(input *terminalEnrollment) error {
	p = p.stage("Server settings")
	if err := p.fields(
		setupInput{"Mailcow certificate name", "Use the DNS name on Mailcow’s IMAPS and HTTPS certificates.", &input.mailcow, false},
		setupInput{"Assistant callback", "Use the exact HTTPS redirect URI registered by your assistant.", &input.redirect, false},
	); err != nil {
		return err
	}
	answer, err := p.choose("Calendar history", "Only turn on tasks and appointments if Mailcow keeps the full CalDAV history.", "off", []setupChoice{
		{"Leave tasks and appointments off", "off"},
		{"I verified that CalDAV history has no cutoff", "enabled"},
	})
	if err != nil {
		return err
	}
	input.historyUnlimited = answer == "enabled"
	var fields []setupInput
	if input.historyUnlimited {
		fields = append(fields, setupInput{"Calendar and task time zone", "Use an IANA time zone such as America/Los_Angeles.", &input.zone, false})
	} else {
		input.zone = "UTC"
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
	data, err := json.Marshal(enrollmentInput{Config: config, Limits: input.settings()})
	if err != nil {
		return plan, errors.New("Could not prepare the installation settings.")
	}
	if err := runHost([]string{"terminal-plan"}, data, &plan); err != nil {
		return Plan{}, err
	}
	// The installer applies the returned configuration, so check that it
	// still describes the exact sites and passkey choice the operator entered.
	if plan.Config.MCP != config.MCP || plan.Config.Issuer != config.Issuer ||
		plan.Config.ChatPasskeys != config.ChatPasskeys || plan.ChatPasskeys != config.chatPasskeysReview() {
		return Plan{}, errors.New("Setup could not verify the planned ChatGPT card address and passkey setting.")
	}
	return plan, nil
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
	data, err := json.Marshal(enrollmentInput{Config: plan.Config, Limits: input.settings(), Registration: &credentials})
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
