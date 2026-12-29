// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func automaticBackupHome(t *testing.T) (home string, installation string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal("resolve the private test directory")
	}
	home = filepath.Join(root, "home")
	installation = filepath.Join(home, "installation")
	if err := os.MkdirAll(installation, 0o700); err != nil {
		t.Fatal("create the private fixture home and installation")
	}
	t.Setenv("HOME", home)
	return home, installation
}

func automaticBackupAgeTools(t *testing.T) (age string, keygen string) {
	t.Helper()
	age, ageErr := exec.LookPath("age")
	keygen, keygenErr := exec.LookPath("age-keygen")
	if ageErr != nil || keygenErr != nil {
		t.Skip("native age and age-keygen are required for this test")
	}
	return age, keygen
}

func containsBackupPath(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func TestAutomaticBackupPreparesAndDiscardsPrivatePaths(t *testing.T) {
	_, keygen := automaticBackupAgeTools(t)
	home, installation := automaticBackupHome(t)
	generated, err := prepareBackup(installation)
	if err != nil || generated == nil {
		t.Fatal("prepare automatic recovery using native age")
	}
	archive, key := generated.paths.archive, generated.paths.recoveryIdentity
	backup := filepath.Dir(archive)
	if filepath.Base(archive) != "before.age" || !containsBackupPath(home, backup) ||
		!containsBackupPath(home, key) || containsBackupPath(installation, archive) ||
		containsBackupPath(installation, key) || containsBackupPath(backup, key) {
		t.Fatal("keep the new backup and separate key in the operator home outside the installation")
	}
	backupInfo, backupErr := os.Lstat(backup)
	keyInfo, keyErr := os.Lstat(key)
	if backupErr != nil || !backupInfo.IsDir() || backupInfo.Mode().Perm() != 0o700 ||
		keyErr != nil || !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0o600 {
		t.Fatal("prepare an owner-private directory and identity file")
	}
	entries, readErr := os.ReadDir(backup)
	if readErr != nil || len(entries) != 0 {
		t.Fatal("leave the backup destination empty before approval")
	}
	public, deriveErr := exec.Command(keygen, "-y", key).Output()
	if deriveErr != nil || !bytes.HasPrefix(public, []byte("age1")) {
		t.Fatal("read a native age recipient from the generated recovery key")
	}
	if !generated.discard() {
		t.Fatal("discard the unused recovery locations after cancellation")
	}
	for _, path := range []string{backup, key} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("remove the unused generated backup folder and recovery key")
		}
	}
	if info, err := os.Stat(installation); err != nil || !info.IsDir() {
		t.Fatal("preserve the installation when cancelling recovery preparation")
	}
}

func TestAutomaticBackupDiscardPreservesChangedObjects(t *testing.T) {
	automaticBackupAgeTools(t)
	for _, scenario := range []string{
		"modified key", "modified key with original size and time", "substituted key", "occupied backup folder",
		"key permission change", "key folder permission change", "backup folder permission change",
	} {
		t.Run(scenario, func(t *testing.T) {
			_, installation := automaticBackupHome(t)
			generated, err := prepareBackup(installation)
			if err != nil || generated == nil {
				t.Fatal("prepare automatic recovery using native age")
			}
			key := generated.paths.recoveryIdentity
			contents, readErr := os.ReadFile(key)
			if readErr != nil {
				t.Fatal("read the generated key for the cancellation fixture")
			}
			preserve := map[string][]byte{key: contents}
			var permissionChange string
			switch scenario {
			case "modified key":
				modified := append(contents, []byte("\n# a comment added by the operator\n")...)
				if err := os.WriteFile(key, modified, 0o600); err != nil {
					t.Fatal("modify the original key file in place")
				}
				preserve[key] = modified
			case "modified key with original size and time":
				original, err := os.Lstat(key)
				if err != nil || len(contents) == 0 {
					t.Fatal("record the original key identity, size and modification time")
				}
				modified := bytes.Clone(contents)
				modified[0] ^= 1
				if err := os.WriteFile(key, modified, 0o600); err != nil {
					t.Fatal("replace one byte without changing the key file size")
				}
				if err := os.Chtimes(key, original.ModTime(), original.ModTime()); err != nil {
					t.Fatal("restore the original modification time on the edited key")
				}
				info, statErr := os.Lstat(key)
				actual, readErr := os.ReadFile(key)
				if statErr != nil || !os.SameFile(original, info) || info.Size() != original.Size() ||
					info.Mode() != original.Mode() || !info.ModTime().Equal(original.ModTime()) ||
					readErr != nil || bytes.Equal(actual, contents) || !bytes.Equal(actual, modified) {
					t.Fatal("verify that the in-place edit changed bytes while preserving inode, size, mode and mtime")
				}
				preserve[key] = modified
			case "substituted key":
				if err := os.Rename(key, key+".original"); err != nil {
					t.Fatal("move the original recovery key aside")
				}
				if err := os.WriteFile(key, contents, 0o600); err != nil {
					t.Fatal("substitute another file with identical bytes")
				}
				preserve[key+".original"] = contents
			case "occupied backup folder":
				archive := generated.paths.archive
				fixture := []byte("existing archive fixture\n")
				if err := os.WriteFile(archive, fixture, 0o600); err != nil {
					t.Fatal("place an existing archive in the recovery folder")
				}
				preserve[archive] = fixture
			case "key permission change":
				permissionChange = key
			case "key folder permission change":
				permissionChange = filepath.Dir(key)
			case "backup folder permission change":
				permissionChange = filepath.Dir(generated.paths.archive)
			}
			var changedInfo os.FileInfo
			var changedMode os.FileMode
			if permissionChange != "" {
				changedInfo, err = os.Lstat(permissionChange)
				if err != nil {
					t.Fatal("identify the generated object before changing permissions")
				}
				changedMode = changedInfo.Mode().Perm() ^ 0o040
				if err := os.Chmod(permissionChange, changedMode); err != nil {
					t.Fatal("change only the permissions on the generated object")
				}
			}
			observed := make(map[string]os.FileInfo, len(preserve))
			for path := range preserve {
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal("identify the objects before attempted cleanup")
				}
				observed[path] = info
			}
			generated.discard()
			if permissionChange != "" {
				info, err := os.Lstat(permissionChange)
				if err != nil || !os.SameFile(changedInfo, info) || info.Mode().Perm() != changedMode {
					t.Fatal("preserve the object and its changed permissions after cleanup")
				}
			}
			for path, expected := range preserve {
				info, statErr := os.Lstat(path)
				actual, readErr := os.ReadFile(path)
				if statErr != nil || !os.SameFile(observed[path], info) || readErr != nil || !bytes.Equal(actual, expected) {
					t.Fatal("preserve the original object identity and contents after cleanup")
				}
			}
		})
	}
}

func TestAutomaticBackupRefusesUnavailableAgeTools(t *testing.T) {
	age, keygen := automaticBackupAgeTools(t)
	for _, scenario := range []struct {
		name   string
		age    string
		keygen string
		tool   string
	}{
		{name: "missing age", keygen: keygen, tool: "age"},
		{name: "missing keygen", age: age, tool: "age-keygen"},
		{name: "incompatible keygen", age: age, keygen: age, tool: "age-keygen"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			home, installation := automaticBackupHome(t)
			commands := t.TempDir()
			for name, target := range map[string]string{"age": scenario.age, "age-keygen": scenario.keygen} {
				if target != "" {
					path, err := filepath.Abs(target)
					if err != nil || os.Symlink(path, filepath.Join(commands, name)) != nil {
						t.Fatal("expose only the intended age tool fixture on PATH")
					}
				}
			}
			t.Setenv("PATH", commands)
			generated, err := prepareBackup(installation)
			if generated != nil || err == nil || !strings.Contains(strings.ToLower(err.Error()), scenario.tool) {
				t.Fatal("report the unavailable or incompatible tool without preparing another backup format")
			}
			entries, readErr := os.ReadDir(home)
			if readErr != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(installation) {
				t.Fatal("leave the operator home unchanged when encrypted backup is unavailable")
			}
		})
	}
}

func TestAutomaticBackupRefusesIneligibleHome(t *testing.T) {
	automaticBackupAgeTools(t)
	home, installation := automaticBackupHome(t)
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal("make the fixture home writable by other accounts")
	}
	generated, err := prepareBackup(installation)
	if generated != nil || err == nil || !strings.Contains(strings.ToLower(err.Error()), "home") {
		t.Fatal("report the ineligible home without preparing another backup format")
	}
	entries, readErr := os.ReadDir(home)
	if readErr != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(installation) {
		t.Fatal("leave the ineligible home unchanged")
	}
}

func TestAutomaticBackupPrequeuedSignalStopsHostLaunch(t *testing.T) {
	commands := t.TempDir()
	marker := filepath.Join(commands, "python-started")
	python := []byte("#!/bin/sh\nprintf '%s\\n' started > \"$PONSONBY_TEST_SIGNAL_HELPER_MARKER\"\nexit 42\n")
	if err := os.WriteFile(filepath.Join(commands, "python3"), python, 0o700); err != nil {
		t.Fatal("prepare the disposable host command double")
	}
	t.Setenv("PATH", commands)
	t.Setenv("PONSONBY_TEST_SIGNAL_HELPER_MARKER", marker)
	args := []string{"upgrade-interactive"}
	stop := make(chan os.Signal, 1)
	if err := runHostWithSignals(args, nil, nil, stop); err == nil {
		t.Fatal("propagate the command double failure without a queued signal")
	}
	if started, err := os.ReadFile(marker); err != nil || string(started) != "started\n" {
		t.Fatal("verify the host launch reaches the command double without a queued signal")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal("clear the control launch marker")
	}

	stop <- os.Interrupt
	if err := runHostWithSignals(args, nil, nil, stop); err == nil {
		t.Fatal("refuse the host operation when cancellation is queued")
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("leave the host command unstarted when cancellation is already queued")
	}
}
