// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

type chatPasskeysReview struct {
	Origin  string `json:"origin"`
	Issuer  string `json:"issuer"`
	Enabled bool   `json:"enabled"`
}

func (config Config) chatPasskeysReview() chatPasskeysReview {
	endpoint := "https://" + config.MCP + "/mcp"
	digest := sha256.Sum256([]byte(endpoint))
	return chatPasskeysReview{
		Origin:  "https://mcp-endpoint-" + hex.EncodeToString(digest[:16]) + ".web-sandbox.oaiusercontent.com",
		Issuer:  "https://" + config.Issuer,
		Enabled: config.ChatPasskeys,
	}
}

func (p setupPrompt) reviewChatPasskeys(review chatPasskeysReview) {
	state := "Off"
	if review.Enabled {
		state = "On"
	}
	p.row("Passkey tests", state)
	p.row("Sign-in site", review.Issuer)
	p.row("ChatGPT card address", review.Origin)
	p.line("Setup finds the card address from your MCP URL. Turning this on lets that address ask for passkeys for the entire sign-in site, across all mailboxes. Only enable it if you trust that address.")
	p.line("The test uses a fictional draft and still requires verification on your device. It cannot send mail or grant permission to send.")
}

func (p setupPrompt) editChatPasskeys(review chatPasskeysReview) (bool, error) {
	p.reviewHeading("Edit ChatGPT passkey tests")
	p.reviewChatPasskeys(review)
	initial := "off"
	if review.Enabled {
		initial = "on"
	}
	offLabel := "Leave passkey tests off"
	if review.Enabled {
		offLabel = "Turn off access from ChatGPT"
	}
	choice, err := p.choose("Allow this ChatGPT card to ask for passkeys?", "", initial, []setupChoice{
		{offLabel, "off"},
		{"Allow passkey tests from this address", "on"},
	})
	return choice == "on", err
}

func guidedChatPasskeys(directory string, prompt setupPrompt) error {
	menu := prompt.stage("ChatGPT passkey tests")
	choice, err := menu.choose("Choose the setting to review",
		"Setup will show the exact addresses, backup options and bundled image before you choose whether to apply.",
		"cancel", []setupChoice{
			{"Cancel", "cancel"},
			{"Review turning passkey tests on", "on"},
			{"Review turning passkey tests off", "off"},
		})
	if errors.Is(err, errSetupCanceled) || (err == nil && choice == "cancel") {
		return errUpgradeCanceled
	}
	if err != nil {
		return err
	}
	return guidedUpgrade(directory, prompt, upgradeSettings{chatPasskeys: choice})
}
