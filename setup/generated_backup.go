// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Only the interactive wizard owns these files. Operator-supplied paths are never removed.
type generatedBackup struct {
	paths             encryptedBackupPaths
	home, folder, key os.FileInfo
	keyDigest         [sha256.Size]byte
	keep              bool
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

func generateRecoveryKey(keygen string, output io.Writer) error {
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
	command.Stdout = output
	return command.Run()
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
	homeInfo, err := parent.Stat()
	if err != nil {
		return nil, errPrepareBackup
	}
	id := rand.Text()[:16]
	folder := filepath.Join(home, "ponsonby-backup-"+id)
	keyPath := filepath.Join(home, "ponsonby-recovery-"+id+".agekey")
	backup := &generatedBackup{home: homeInfo, paths: encryptedBackupPaths{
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
	digest := sha256.New()
	generationErr := generateRecoveryKey(keygen, io.MultiWriter(key, digest))
	copy(backup.keyDigest[:], digest.Sum(nil))
	syncErr := key.Sync()
	backup.key, err = key.Stat()
	closeErr := key.Close()
	if generationErr != nil || syncErr != nil || err != nil || closeErr != nil || parent.Sync() != nil {
		backup.discard()
		return nil, errors.New("Could not save a recovery key. Check age-keygen and free space in your home folder.")
	}
	return backup, nil
}

func sameOwnerAndMode(current, original os.FileInfo) bool {
	before, after := original.Sys().(*syscall.Stat_t), current.Sys().(*syscall.Stat_t)
	return os.SameFile(current, original) && current.Mode() == original.Mode() &&
		before.Uid == after.Uid && before.Gid == after.Gid
}

func removeUnchanged(path string, original os.FileInfo) bool {
	current, err := os.Lstat(path)
	return err == nil && sameOwnerAndMode(current, original) &&
		current.Size() == original.Size() && current.ModTime().Equal(original.ModTime()) &&
		os.Remove(path) == nil
}

func (b *generatedBackup) discardKey() bool {
	// The operator may have edited a key in place and restored its timestamp.
	// Compare it to the bytes generated for this review, keeping no key copy.
	path := b.paths.recoveryIdentity
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !sameOwnerAndMode(current, b.key) || current.Size() != b.key.Size() {
		return false
	}
	digest := sha256.New()
	n, err := io.CopyN(digest, file, b.key.Size())
	return err == nil && n == b.key.Size() && bytes.Equal(digest.Sum(nil), b.keyDigest[:]) &&
		removeUnchanged(path, b.key)
}

func (b *generatedBackup) discard() bool {
	// Never recurse or unlink a replacement. A nonempty directory might
	// contain an archive, so preserve its key if removing that directory fails.
	home, err := os.Lstat(filepath.Dir(b.paths.recoveryIdentity))
	if err != nil || !sameOwnerAndMode(home, b.home) || !removeUnchanged(filepath.Dir(b.paths.archive), b.folder) {
		return false
	}
	return b.key == nil || b.discardKey()
}

func (b *generatedBackup) finish(prompt setupPrompt) {
	if b.keep {
		prompt.line("Keep the previous image and any saved backup. Store the recovery key separately.")
		prompt.row("Recovery key file", b.paths.recoveryIdentity)
	} else if !b.discard() {
		prompt.line("Setup could not safely remove the unused recovery files. Check your home folder.")
	}
}
