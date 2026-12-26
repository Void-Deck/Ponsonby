// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

func mailcowLocation(config Config) string {
	if config.Location == "local" {
		return "On this Docker host"
	}
	return "On a different host"
}

func (p setupPrompt) review(plan Plan) {
	p.reviewHeading("Review setup")
	p.line("Services start only after you finish setup in your browser.")
	config := plan.Config
	p.heading("Public addresses")
	p.row("Assistant", "https://"+config.MCP+"/mcp")
	p.row("Sign-in host", config.Issuer)
	p.row("Traefik entry point", config.Entrypoint)
	if config.Resolver == "" {
		p.row("Certificates", "Use existing Traefik certificates")
	} else {
		p.row("Certificate resolver", config.Resolver)
	}

	p.heading("Mailcow and networks")
	p.row("Mailcow", mailcowLocation(config))
	p.row("Traefik network", config.ProxyNetwork)
	p.row("Mailcow network", config.MailNetwork)
	p.row("Inbox · IMAPS 993", config.IMAPS)
	p.row("Web · HTTPS 443", config.HTTPS)
	p.line("You confirmed that sending mail requires sign-in.")
	if config.EventNetwork == "" {
		p.row("Notifications", "Off")
	} else {
		p.row("Notifications", config.EventNetwork)
		p.line("You confirmed the notification network is dedicated and isolated from private services.")
	}

	p.heading("Installation")
	p.row("Install directory", config.Directory)
	p.row("Compose project", config.Project)
	p.row("Services", strings.Join(plan.Services, ", "))
	p.row("Ponsonby image", plan.Image)
	p.line(plan.Storage)

	p.heading("Browser setup")
	p.row("On this host", "127.0.0.1:8766")
	if config.SSH != "" {
		p.row("SSH destination", config.SSH)
		p.line("Continue to see the SSH forwarding command.")
	} else {
		p.line("For a remote host, use SSH port forwarding to open setup on your computer.")
	}
	for _, warning := range plan.Warnings {
		p.line("• " + warning)
	}
}

func (p setupPrompt) reviewHeading(title string) {
	if p.plain {
		p.heading(title)
	} else {
		lipgloss.Fprintln(os.Stdout, "\n"+p.banner(title))
	}
}

func (p setupPrompt) heading(text string) {
	fmt.Fprintln(os.Stdout)
	if p.plain {
		p.line(text)
	} else {
		lipgloss.Fprintln(os.Stdout, badge.Render(" "+text+" "))
	}
}

func (p setupPrompt) row(label, value string) {
	lipgloss.Fprintln(os.Stdout, p.setting(label, value))
}

func (p setupPrompt) line(text string) {
	fmt.Fprintln(os.Stdout, ansi.Wrap(safeTerminalText(text), p.width, ""))
}
