// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestPackageHostUsesPresentToolsWithoutPrompt(t *testing.T) {
	host := packageHost{
		osRelease: "ID=fedora\n",
		uid:       1000,
		lookup:    packageTestLookup("python3", "openssl", "age", "age-keygen"),
		run:       rejectPackageCommand(t),
	}
	prompt := packageTestPrompt(context.Background(), "settings\n")
	output, err := capturePackagePrompt(t, func() error {
		return host.ensure(prompt, "python3", "openssl", "age", "age-keygen")
	})
	if err != nil || output != "" {
		t.Fatalf("present tools prompted or failed: output=%q, err=%v", output, err)
	}
	if nextLine, err := prompt.input.ReadString('\n'); nextLine != "settings\n" || err != nil {
		t.Fatalf("tool check consumed the next wizard answer: %q, %v", nextLine, err)
	}
}

func TestPackageHostInstallsOnlyMissingPackagesAfterApproval(t *testing.T) {
	tests := []struct {
		name      string
		osRelease string
		uid       int
		tools     []string
		present   []string
		missing   []string
		packages  []string
	}{
		{
			name: "Debian as root", osRelease: "ID=debian\n",
			tools:   []string{"python3", "openssl"},
			present: []string{"/usr/bin/apt-get", "openssl"},
			missing: []string{"python3"}, packages: []string{"python3"},
		},
		{
			name: "Ubuntu with noninteractive sudo", osRelease: "ID=\"ubuntu\"\n",
			uid: 1000, tools: []string{"age", "age-keygen"},
			present: []string{"/usr/bin/apt-get", "/usr/bin/sudo"},
			missing: []string{"age", "age-keygen"}, packages: []string{"age"},
		},
		{
			name: "age key generator alone", osRelease: "ID=debian\n",
			tools:   []string{"age", "age-keygen"},
			present: []string{"/usr/bin/apt-get", "age"},
			missing: []string{"age-keygen"}, packages: []string{"age"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const privateValue = "/fixture/do-not-inherit"
			t.Setenv("PONSONBY_TEST_SECRET", privateValue)
			t.Setenv("APT_CONFIG", privateValue)
			t.Setenv("SUDO_ASKPASS", privateValue)
			t.Setenv("PATH", privateValue)

			prompt := packageTestPrompt(context.Background(), "2\nsettings\n")
			preinstalled := packageTestLookup(test.present...)
			newlyInstalled := packageTestLookup(test.missing...)
			var calls int
			rechecked := make(map[string]bool)
			host := packageHost{
				osRelease: test.osRelease,
				uid:       test.uid,
				lookup: func(name string) (string, error) {
					if calls == 2 && slices.Contains(test.missing, name) {
						rechecked[name] = true
						return newlyInstalled(name)
					}
					return preinstalled(name)
				},
				run: func(cmd *exec.Cmd) error {
					if next, err := prompt.input.Peek(len("settings")); string(next) != "settings" || err != nil {
						t.Fatalf("command ran before explicit approval or consumed later input: %q, %v", next, err)
					}
					if cmd.Dir != "/" {
						t.Errorf("package command directory = %q, want /", cmd.Dir)
					}
					for _, item := range cmd.Environ() {
						if strings.Contains(item, privateValue) {
							t.Error("package command inherited unsafe environment")
						}
					}
					args := packageTestAPTArguments(t, cmd, test.uid)
					switch calls {
					case 0:
						assertPackageTestAPTUpdate(t, args)
					case 1:
						expected := []string{"--no-remove", "--no-upgrade", "--no-install-recommends", "-y"}
						expected = append(expected, test.packages...)
						actual := slices.Clone(args[1:])
						slices.Sort(expected)
						slices.Sort(actual)
						if args[0] != "install" || !slices.Equal(actual, expected) {
							t.Errorf("install arguments = %q, want install with %q", args, expected)
						}
					default:
						t.Fatalf("unexpected package command %q", args)
					}
					calls++
					return nil
				},
			}
			output, err := capturePackagePrompt(t, func() error { return host.ensure(prompt, test.tools...) })
			if err != nil || calls != 2 {
				t.Fatalf("approved installation made %d package calls and returned %v", calls, err)
			}
			for _, name := range test.missing {
				if !rechecked[name] {
					t.Errorf("%s was never checked after installation", name)
				}
			}
			approval := strings.ToLower(output)
			for _, text := range append([]string{"install packages", "apt"}, test.missing...) {
				if !strings.Contains(approval, text) {
					t.Errorf("approval prompt did not name %q: %q", text, output)
				}
			}
			if !strings.Contains(approval, "refresh") && !strings.Contains(approval, "update") {
				t.Errorf("approval prompt did not explain the package list refresh: %q", output)
			}
		})
	}
}

func TestPackageHostRefusesWithoutRunningAPT(t *testing.T) {
	tests := []struct {
		name       string
		osRelease  string
		uid        int
		present    []string
		response   string
		tool       string
		diagnostic string
	}{
		{"default No", "ID=debian\n", 0, []string{"/usr/bin/apt-get"}, "\n2\n", "age", "age"},
		{"explicit No", "ID=debian\n", 0, []string{"/usr/bin/apt-get"}, "1\n2\n", "age", "age"},
		{"closed input", "ID=debian\n", 0, []string{"/usr/bin/apt-get"}, "", "age", ""},
		{"derivative", "ID=other\nID_LIKE=debian\n", 0, []string{"/usr/bin/apt-get"}, "2\n", "age", "age"},
		{"conflicting IDs", "ID=debian\nID=ubuntu\n", 0, []string{"/usr/bin/apt-get"}, "2\n", "age", "age"},
		{"missing apt-get", "ID=debian\n", 0, nil, "2\n", "age", "apt-get"},
		{"missing sudo", "ID=debian\n", 1000, []string{"/usr/bin/apt-get"}, "2\n", "age", "sudo"},
		{"Docker remains manual", "ID=debian\n", 0, []string{"/usr/bin/apt-get"}, "2\n", "docker", "docker"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := packageHost{
				osRelease: test.osRelease,
				uid:       test.uid,
				lookup:    packageTestLookup(test.present...),
				run:       rejectPackageCommand(t),
			}
			prompt := packageTestPrompt(context.Background(), test.response)
			output, err := capturePackagePrompt(t, func() error { return host.ensure(prompt, test.tool) })
			if err == nil {
				t.Fatal("missing tool was accepted")
			}
			if !strings.Contains(strings.ToLower(output+err.Error()), test.diagnostic) {
				t.Errorf("refusal did not identify %q: output=%q, err=%v", test.diagnostic, output, err)
			}
		})
	}
}

func TestPackageHostStopsAtPackageFailureOrMissingCommand(t *testing.T) {
	const privateChildError = "fixture credentials and raw terminal output"
	tests := []struct {
		name       string
		failAtCall int
		wantCalls  int
		diagnostic []string
	}{
		{"failed refresh", 1, 1, []string{"update", "refresh"}},
		{"failed install", 2, 2, []string{"install"}},
		{"missing after successful install", 0, 2, []string{"age-keygen"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			beforeInstall := packageTestLookup("/usr/bin/apt-get")
			afterInstall := packageTestLookup("/usr/bin/apt-get", "age")
			calls := 0
			host := packageHost{
				osRelease: "ID=debian\n",
				lookup: func(name string) (string, error) {
					if calls == 2 && test.failAtCall == 0 {
						return afterInstall(name)
					}
					return beforeInstall(name)
				},
				run: func(cmd *exec.Cmd) error {
					calls++
					if calls == test.failAtCall {
						for _, stream := range []io.Writer{cmd.Stdout, cmd.Stderr} {
							if stream != nil {
								_, _ = io.WriteString(stream, privateChildError)
							}
						}
						return errors.New(privateChildError)
					}
					return nil
				},
			}
			prompt := packageTestPrompt(context.Background(), "2\n")
			output, err := capturePackagePrompt(t, func() error { return host.ensure(prompt, "age", "age-keygen") })
			if err == nil || calls != test.wantCalls {
				t.Fatalf("package failure made %d commands, expected %d and an error, got %v", calls, test.wantCalls, err)
			}
			diagnostic := output + err.Error()
			if strings.Contains(diagnostic, privateChildError) {
				t.Error("package failure exposed raw child output or error")
			}
			if !slices.ContainsFunc(test.diagnostic, func(word string) bool {
				return strings.Contains(strings.ToLower(err.Error()), word)
			}) {
				t.Errorf("package failure did not identify %q: %v", test.diagnostic, err)
			}
		})
	}
}

func TestPackageHostCancellationPrecludesFurtherCommands(t *testing.T) {
	t.Run("before offer", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		host := packageHost{
			osRelease: "ID=debian\n",
			lookup:    packageTestLookup("/usr/bin/apt-get"),
			run:       rejectPackageCommand(t),
		}
		prompt := packageTestPrompt(ctx, "2\n")
		if _, err := capturePackagePrompt(t, func() error { return host.ensure(prompt, "age") }); err == nil {
			t.Fatal("canceled package installation reported success")
		}
	})
	t.Run("as refresh completes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		refreshRan := false
		host := packageHost{
			osRelease: "ID=debian\n",
			lookup:    packageTestLookup("/usr/bin/apt-get"),
			run: func(cmd *exec.Cmd) error {
				if refreshRan {
					t.Fatalf("ran a second command after cancellation: %q", cmd.Args)
				}
				assertPackageTestAPTUpdate(t, packageTestAPTArguments(t, cmd, 0))
				refreshRan = true
				cancel()
				return nil
			},
		}
		prompt := packageTestPrompt(ctx, "2\n")
		if _, err := capturePackagePrompt(t, func() error { return host.ensure(prompt, "age") }); err == nil || !refreshRan {
			t.Fatalf("expected refresh followed by cancellation: refresh=%v, err=%v", refreshRan, err)
		}
	})
}

func packageTestLookup(present ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		if !slices.Contains(present, name) {
			return "", exec.ErrNotFound
		}
		if strings.HasPrefix(name, "/") {
			return name, nil
		}
		return "/usr/bin/" + name, nil
	}
}

func rejectPackageCommand(t *testing.T) func(*exec.Cmd) error {
	t.Helper()
	return func(cmd *exec.Cmd) error {
		t.Helper()
		t.Fatalf("unexpected package command %q", cmd.Args)
		return nil
	}
}

func packageTestPrompt(ctx context.Context, input string) setupPrompt {
	return setupPrompt{
		ctx: ctx, plain: true, input: bufio.NewReader(strings.NewReader(input)),
		width: 100, height: 30,
	}
}

func capturePackagePrompt(t *testing.T, ensure func() error) (string, error) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "prompt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = file, file
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()

	ensureErr := ensure()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(output), ensureErr
}

func packageTestAPTArguments(t *testing.T, cmd *exec.Cmd, uid int) []string {
	t.Helper()
	if len(cmd.Args) < 2 {
		t.Fatalf("missing package command arguments: %q", cmd.Args)
	}
	args := cmd.Args[1:]
	if uid == 0 {
		if cmd.Path != "/usr/bin/apt-get" {
			t.Fatalf("root package program = %q, want /usr/bin/apt-get", cmd.Path)
		}
		return args
	}
	if cmd.Path != "/usr/bin/sudo" || args[0] != "-n" {
		t.Fatalf("expected absolute noninteractive sudo, got %q %q", cmd.Path, args)
	}
	args = args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) < 2 || args[0] != "/usr/bin/apt-get" {
		t.Fatalf("expected absolute APT command under sudo, got %q", args)
	}
	return args[1:]
}

func assertPackageTestAPTUpdate(t *testing.T, args []string) {
	t.Helper()
	const requiredOption = "APT::Update::Error-Mode=any"
	valid := slices.Equal(args, []string{"update", "-o", requiredOption}) ||
		slices.Equal(args, []string{"-o", requiredOption, "update"})
	if !valid {
		t.Errorf("refresh arguments = %q, want update with %s", args, requiredOption)
	}
}
