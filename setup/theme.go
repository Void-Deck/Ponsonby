// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// The stamp and selection use paired colours. Body copy inherits the
// operator's terminal colours, including on light SSH clients.
var (
	ink    = lipgloss.Color("#165740")
	paper  = lipgloss.Color("#faf7ed")
	mint   = lipgloss.Color("#a6efd1")
	coral  = lipgloss.Color("#ff946e")
	pine   = lipgloss.Color("#428c7a")
	strong = lipgloss.NewStyle().Bold(true)
	stamp  = strong.Foreground(ink).Background(coral)
	badge  = strong.Foreground(paper).Background(ink)
)

func (p setupPrompt) stage(name string) setupPrompt {
	p.section = name
	if p.plain {
		p.heading(name)
	}
	return p
}

func (p setupPrompt) compact() bool {
	return p.width < 60 || (p.height > 0 && p.height < 20)
}

func (p setupPrompt) theme(dark bool) *huh.Styles {
	styles := huh.ThemeBase(dark)
	field := &styles.Focused
	if p.compact() || p.section == "" {
		field.Base = field.Base.BorderForeground(pine)
	} else {
		field.Base = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(pine).Padding(1, 2)
		field.Description = field.Description.MarginBottom(1)
	}
	field.Title = strong
	field.TextInput.Prompt = strong.Foreground(coral)
	field.SelectSelector = strong.Foreground(coral).SetString("❯ ")
	field.SelectedOption = strong.Foreground(ink).Background(mint)
	field.ErrorIndicator = stamp.SetString(" ! ")
	field.ErrorMessage = strong
	styles.Blurred = *field
	styles.Help.ShortKey = strong
	styles.Help.ShortDesc = lipgloss.NewStyle()
	styles.Help.ShortSeparator = lipgloss.NewStyle().Foreground(pine)
	return styles
}

func (p setupPrompt) banner(title string) string {
	name := stamp.Render(" ✉ ") + badge.Render(" Ponsonby setup ")
	if p.total == 0 {
		return name + "  " + strong.Render(title)
	}
	progress := "Editing"
	if p.step > 0 {
		progress = fmt.Sprintf("Step %d of %d", p.step, p.total)
	}
	if p.compact() {
		return name + "  " + progress + "\n" + strong.Render(title)
	}
	left := name + "  " + strong.Render(title)
	space := p.width - lipgloss.Width(left) - len(progress)
	heading := left + strings.Repeat(" ", max(1, space)) + progress
	complete := p.width * p.step / p.total
	rule := lipgloss.NewStyle().Foreground(pine)
	done := strong.Foreground(mint).Render(strings.Repeat("━", complete))
	return heading + "\n" + done + rule.Render(strings.Repeat("─", p.width-complete))
}

func (p setupPrompt) styleForm(form *huh.Form) {
	keys := huh.NewDefaultKeyMap()
	keys.Input.Submit.SetHelp("enter", "continue")
	keys.Select.Submit.SetHelp("enter", "select")
	form.WithKeyMap(keys).WithTheme(huh.ThemeFunc(p.theme)).WithWidth(p.width)
	// Review must stay in scrollback, including long digests and warnings.
	if p.section == "" {
		return
	}
	p.summary = ansi.Wrap(p.summary, p.width, "")
	form.WithLayout(promptLayout{Layout: huh.LayoutDefault, prompt: p})
	// A very long network name or several warnings can exceed one screen.
	// Keep those scrollable instead of clipping them in the alternate buffer.
	formRows := 21 // Banner, spacing, up to ten menu lines, frame and help.
	if p.compact() {
		formRows = 15
	}
	if p.height >= formRows+lipgloss.Height(p.summary) {
		form.WithViewHook(func(view tea.View) tea.View {
			view.AltScreen = true
			return view
		})
	}
}

// Keep the step and its detected settings in the same redraw as the
// active Huh field. Leave navigation and validation to the default layout.
type promptLayout struct {
	huh.Layout
	prompt setupPrompt
}

func (layout promptLayout) View(form *huh.Form) string {
	p := layout.prompt
	body := layout.Layout.View(form)
	header := p.banner(p.section)
	if p.summary != "" {
		header += "\n\n" + p.summary
	}
	if p.compact() {
		return header + "\n" + body
	}
	return "\n" + header + "\n\n" + body + "    " + strong.Render("ctrl+c") + " cancel"
}

func (p setupPrompt) setting(label, value string) string {
	value = safeTerminalText(value)
	if p.plain || p.compact() {
		return ansi.Wrap(label+": "+value, p.width, "")
	}
	const column = 22
	key := lipgloss.NewStyle().Width(column).Render(label)
	text := strong.Render(ansi.Hardwrap(value, p.width-column, true))
	return lipgloss.JoinHorizontal(lipgloss.Top, key, text)
}
