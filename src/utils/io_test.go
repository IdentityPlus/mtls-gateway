/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func Test_write_to_file_creates_folders_and_replaces(t *testing.T) {
	target := filepath.Join(t.TempDir(), "conf", "http", "example.com.conf")

	if err := WriteToFile(target, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := WriteToFile(target, []byte("server {}")); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "server {}" {
		t.Fatalf("content: %q, %v", content, err)
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o644 {
		t.Fatalf("permissions: %v", info.Mode().Perm())
	}
}

func Test_move_file_installs_the_work_copy(t *testing.T) {
	folder := t.TempDir()
	work := filepath.Join(folder, "work.conf")
	live := filepath.Join(folder, "live.conf")

	if err := os.WriteFile(work, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := MoveFile(work, live); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(live); string(content) != "new" {
		t.Fatalf("content: %q", content)
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatal("the work copy is gone")
	}
}
