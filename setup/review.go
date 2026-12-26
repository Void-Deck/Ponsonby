// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

func (p setupPrompt) review(plan Plan) {
	p.heading("Review setup")
	p.line("Confirm these settings before opening the setup page. Setup starts the services only after you complete the browser steps.")
	config := plan.Config
	p.heading("Public addresses and install settings")
	p.line("Install directory: " + config.Directory)
	p.line("Compose project: " + config.Project)
	p.line("Services: " + strings.Join(plan.Services, ", "))
	p.line(plan.Storage)
	p.line("Ponsonby image: " + plan.Image)
	p.line("Assistant address: https://" + config.MCP + "/mcp")
	p.line("Sign-in host: " + config.Issuer)
	p.line("Traefik entry point: " + config.Entrypoint)
	if config.Resolver == "" {
		p.line("HTTPS certificates: use existing Traefik certificates")
	} else {
		p.line("Certificate resolver: " + config.Resolver)
	}

	p.heading("Mailcow and network safety")
	if config.Location == "local" {
		p.line("Mailcow runs on this Docker host.")
	} else {
		p.line("Mailcow runs on a different host.")
	}
	p.line("Traefik network: " + config.ProxyNetwork)
	p.line("Mailcow network: " + config.MailNetwork)
	p.line("Mailcow IMAPS on port 993: " + config.IMAPS)
	p.line("Mailcow HTTPS on port 443: " + config.HTTPS)
	p.line("You checked that this network cannot send mail without signing in.")
	if config.EventNetwork == "" {
		p.line("Event notifications are off.")
	} else {
		p.line("Notification network: " + config.EventNetwork)
		p.line("You checked that the notification network is dedicated and isolated from private services.")
	}

	p.heading("Browser setup")
	p.line("The setup page listens on 127.0.0.1:8766 on this Docker host.")
	if config.SSH != "" {
		p.line("Show an SSH forwarding command for " + config.SSH + " after you continue.")
	} else {
		p.line("If the Docker host is remote, use SSH port forwarding to reach the page from your computer.")
	}
	for _, warning := range plan.Warnings {
		p.line("Check: " + warning)
	}
}

func (p setupPrompt) heading(text string) {
	fmt.Fprintln(os.Stdout)
	if p.plain || os.Getenv("TERM") == "dumb" {
		p.line(text)
		return
	}
	style := lipgloss.NewStyle().Bold(true)
	if _, noColor := os.LookupEnv("NO_COLOR"); !noColor {
		style = style.Foreground(lipgloss.Color("6"))
	}
	lipgloss.Fprintln(os.Stdout, style.Render(text))
}

func (p setupPrompt) line(text string) {
	width := 76
	if p.width > 0 {
		width = min(p.width, width)
	}
	fmt.Fprintln(os.Stdout, ansi.Wrap(safeTerminalText(text), width, ""))
}
