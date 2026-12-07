/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package files

import (
	"os"
	"path/filepath"
	"testing"
)

func Test_write_atomically_replaces_with_the_given_permissions(t *testing.T) {
	folder := t.TempDir()
	target := filepath.Join(folder, "example.com.key")

	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write_Atomically(target, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(target)
	if err != nil || string(content) != "new" {
		t.Fatalf("content: %q, %v", content, err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions: %v, %v", info.Mode().Perm(), err)
	}

	entries, _ := os.ReadDir(folder)
	if len(entries) != 1 {
		t.Fatalf("no temporary file left behind: %v", entries)
	}
}

func Test_copy_file_atomically(t *testing.T) {
	folder := t.TempDir()
	source := filepath.Join(folder, "fullchain.pem")
	target := filepath.Join(folder, "example.com.cer")

	if err := os.WriteFile(source, []byte("chain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Copy_File_Atomically(source, target, 0o644); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(target); string(content) != "chain" {
		t.Fatalf("content: %q", content)
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o644 {
		t.Fatalf("permissions: %v", info.Mode().Perm())
	}

	if err := Copy_File_Atomically(filepath.Join(folder, "missing"), target, 0o644); err == nil {
		t.Fatal("a missing source: an error")
	}
	if content, _ := os.ReadFile(target); string(content) != "chain" {
		t.Fatalf("a failed copy leaves the destination untouched: %q", content)
	}
}

func Test_write_atomically_fails_cleanly_without_the_folder(t *testing.T) {
	if err := Write_Atomically(filepath.Join(t.TempDir(), "missing", "x"), []byte("x"), 0o600); err == nil {
		t.Fatal("an error")
	}
}

func Test_move_file(t *testing.T) {
	folder := t.TempDir()
	source := filepath.Join(folder, "work.conf")
	target := filepath.Join(folder, "live.conf")

	if err := os.WriteFile(source, []byte("server {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Move_File(source, target); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(target); string(content) != "server {}" {
		t.Fatalf("content: %q", content)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatal("the source is gone")
	}
	if err := Move_File(filepath.Join(folder, "missing"), target); err == nil {
		t.Fatal("a missing source: an error")
	}
}
