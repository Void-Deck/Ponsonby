// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Only the interactive wizard owns these files. Operator-supplied paths are never removed.
type generatedBackup struct {
	paths       encryptedBackupPaths
	folder, key os.FileInfo
	keep        bool
}

var errPrepareBackup = errors.New("Could not prepare private backup files. Check your home folder and available space, or choose an existing age key.")

func backupHome(directory string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !validUpgradePath(home) || home != filepath.Clean(home) || home == "/" {
		return "", errPrepareBackup
	}
	// The planner checks the destination again. Check the parent before creating
	// anything, including when HOME was supplied by an SSH environment.
	for path := home; path != "/"; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || path == filepath.Clean(directory) {
			return "", errPrepareBackup
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return "", errPrepareBackup
		}
		owned := int(stat.Uid) == os.Geteuid()
		trustedAncestor := path != home && stat.Uid == 0
		if !owned && !trustedAncestor {
			return "", errPrepareBackup
		}
		if info.Mode().Perm()&0o022 != 0 && (path == home || info.Mode()&os.ModeSticky == 0) {
			return "", errPrepareBackup
		}
	}
	return home, nil
}

func generateRecoveryKey(keygen string, file *os.File) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Older age releases only generate native X25519 keys and lack -pq.
	help, err := exec.CommandContext(ctx, keygen, "-help").CombinedOutput()
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, keygen)
	if bytes.Contains(help, []byte("-pq=false")) {
		command.Args = append(command.Args, "-pq=false")
	}
	command.Stdout = file
	if err := command.Run(); err != nil {
		return err
	}
	return file.Sync()
}

func prepareBackup(directory string) (*generatedBackup, error) {
	keygen, err := exec.LookPath("age-keygen")
	_, ageErr := exec.LookPath("age")
	if err != nil || ageErr != nil {
		return nil, errors.New("Install age and age-keygen on the Docker host to create an encrypted backup. No services stopped.")
	}
	home, err := backupHome(directory)
	if err != nil {
		return nil, err
	}
	parent, err := os.Open(home)
	if err != nil {
		return nil, errPrepareBackup
	}
	defer parent.Close()
	id := rand.Text()[:16]
	folder := filepath.Join(home, "ponsonby-backup-"+id)
	keyPath := filepath.Join(home, "ponsonby-recovery-"+id+".agekey")
	backup := &generatedBackup{paths: encryptedBackupPaths{
		archive: filepath.Join(folder, "before.age"), recoveryIdentity: keyPath,
	}}
	if err := os.Mkdir(folder, 0o700); err != nil {
		return nil, errPrepareBackup
	}
	backup.folder, err = os.Lstat(folder)
	if err != nil || !backup.folder.IsDir() {
		return nil, errPrepareBackup
	}
	key, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		backup.discard()
		return nil, errPrepareBackup
	}
	generationErr := generateRecoveryKey(keygen, key)
	backup.key, err = key.Stat()
	closeErr := key.Close()
	if generationErr != nil || err != nil || closeErr != nil || parent.Sync() != nil {
		backup.discard()
		return nil, errors.New("Could not save a recovery key. Check age-keygen and free space in your home folder.")
	}
	return backup, nil
}

func (b *generatedBackup) discard() bool {
	// Never recurse or unlink a replacement. A nonempty directory might
	// contain an archive, so preserve its key if removing that directory fails.
	folder := filepath.Dir(b.paths.archive)
	current, err := os.Lstat(folder)
	if err != nil || !os.SameFile(current, b.folder) || os.Remove(folder) != nil {
		return false
	}
	if b.key == nil {
		return true
	}
	current, err = os.Lstat(b.paths.recoveryIdentity)
	return err == nil && os.SameFile(current, b.key) && current.Size() == b.key.Size() &&
		current.ModTime().Equal(b.key.ModTime()) && os.Remove(b.paths.recoveryIdentity) == nil
}

func (b *generatedBackup) finish(prompt setupPrompt) {
	if b.keep {
		prompt.line("Keep the previous image and any saved backup. Store the recovery key separately.")
		prompt.row("Recovery key file", b.paths.recoveryIdentity)
	} else if !b.discard() {
		prompt.line("Setup could not safely remove the unused recovery files. Check your home folder.")
	}
}
