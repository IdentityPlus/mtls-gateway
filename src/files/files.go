/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Package files writes files safely: in one step, so a reader (openresty, the gateway after a
// restart) never sees a half-written file, and durably, so a crash leaves the old content or the
// new one.
package files

import (
	"fmt"
	"os"
	"path/filepath"
)

// Copy_File_Atomically copies a file over another in one step (see Write_Atomically).
func Copy_File_Atomically(source string, destination string, mode os.FileMode) error {
	content, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", source, err)
	}
	return Write_Atomically(destination, content, mode)
}

// Write_Atomically replaces a file in one step: readers see the old content or the new one,
// never a part, and after a crash the file is one or the other. The content goes to a temporary
// file in the same folder, created with the given permissions, synced to disk, then renamed over
// the destination; the folder is synced so the rename itself is durable.
func Write_Atomically(destination string, content []byte, mode os.FileMode) (err error) {
	folder := filepath.Dir(destination)

	temporary, err := os.CreateTemp(folder, "."+filepath.Base(destination)+".*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create a temporary file in %s: %w", folder, err)
	}
	defer func() {
		if err != nil {
			os.Remove(temporary.Name()) // nothing half written is left behind
		}
	}()

	if err = temporary.Chmod(mode); err != nil {
		temporary.Close()
		return fmt.Errorf("failed to set the permissions of %s: %w", temporary.Name(), err)
	}
	if _, err = temporary.Write(content); err != nil {
		temporary.Close()
		return fmt.Errorf("failed to write %s: %w", temporary.Name(), err)
	}
	if err = temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("failed to sync %s: %w", temporary.Name(), err)
	}
	if err = temporary.Close(); err != nil {
		return fmt.Errorf("failed to close %s: %w", temporary.Name(), err)
	}
	if err = os.Rename(temporary.Name(), destination); err != nil {
		return fmt.Errorf("failed to replace %s: %w", destination, err)
	}

	sync_folder(folder)
	return nil
}

// Move_File moves a file: a rename when source and destination are on the same file system (one
// step), otherwise a copy in one step followed by removing the source.
func Move_File(source string, destination string) error {
	if err := os.Rename(source, destination); err == nil {
		sync_folder(filepath.Dir(destination))
		return nil
	}

	info, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", source, err)
	}
	if err := Copy_File_Atomically(source, destination, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Remove(source); err != nil {
		return fmt.Errorf("failed to remove source file: %w", err)
	}
	return nil
}

// sync_folder makes a rename in the folder durable; best effort, as not every file system
// supports it.
func sync_folder(folder string) {
	if directory, err := os.Open(folder); err == nil {
		directory.Sync()
		directory.Close()
	}
}
