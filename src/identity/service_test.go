/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

// write_id writes an ID the way earlier gateways did: four files, 0644, a self-signed
// certificate with the given serial and common name.
func write_id(t *testing.T, folder string, name string, serial int64) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{"test"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	key_der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		".cer":      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		".key":      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key_der}),
		".p12":      []byte("not read by the gateway"),
		".password": []byte("secret"),
	}
	for extension, content := range files {
		if err := os.WriteFile(filepath.Join(folder, name+extension), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// gateway_directory builds an identity directory as earlier gateways left it.
func gateway_directory(t *testing.T, domain string) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "identity", domain)
	write_id(t, directory, "Mtls-Gateway", 1001)
	write_id(t, filepath.Join(directory, "service-id"), domain, 2002)
	if err := os.WriteFile(filepath.Join(directory, "service-id", "identity-plus-root-ca.cer"), []byte("-----BEGIN CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return directory
}

func Test_open_reads_the_existing_gateway_layout(t *testing.T) {
	directory := gateway_directory(t, "api.example.com")

	s, err := Open(directory, "Mtls-Gateway", "broker.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if s.Domain != "api.example.com" || s.Directory != directory {
		t.Fatalf("domain and directory: %q, %q", s.Domain, s.Directory)
	}
	certificate, err := s.Agent_certificate()
	if err != nil || certificate.SerialNumber.Int64() != 1001 || certificate.Subject.CommonName != "Mtls-Gateway" {
		t.Fatalf("the agent's certificate: %v, %v", certificate, err)
	}
	if s.Stats() != (Stats{}) || time.Since(s.Last_reset()) > time.Minute {
		t.Fatalf("a new service starts empty, reset when opened: %+v, %v", s.Stats(), s.Last_reset())
	}

	opened := s.Last_reset()
	time.Sleep(2 * time.Millisecond)
	if err := s.Clear_cache(context.Background()); err != nil || !s.Last_reset().After(opened) {
		t.Fatalf("clearing the cache records the time: %v, %v", s.Last_reset(), err)
	}
	if s.Agent.Endpoint() != "https://selfauthority.broker.test/api/rest/v2" {
		t.Fatalf("the agent talks to the configured broker on API v2: %s", s.Agent.Endpoint())
	}
}

func Test_open_refuses_an_incomplete_directory(t *testing.T) {
	empty := t.TempDir()
	if _, err := Open(empty, "Mtls-Gateway", "broker.test", 0); err == nil {
		t.Fatal("no agent ID: an error")
	}

	no_service := filepath.Join(t.TempDir(), "identity", "x")
	write_id(t, no_service, "Mtls-Gateway", 1001)
	if _, err := Open(no_service, "Mtls-Gateway", "broker.test", 0); err == nil {
		t.Fatal("no service ID: an error")
	}

	if _, err := Open(gateway_directory(t, "a.example.com"), "Other-Name", "broker.test", 0); err == nil {
		t.Fatal("another device name: no agent ID under that name, an error")
	}
}

func Test_parse_serial(t *testing.T) {
	cases := map[string]int64{
		"0x3E9":     1001,
		"0x03e9":    1001,
		"03:E9":     1001,
		"1001":      1001,
		" 0x3E9 \n": 1001,
	}
	for text, want := range cases {
		got, err := Parse_serial(text)
		if err != nil || got.Int64() != want {
			t.Errorf("%q: got %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "0x", "0xZZ", "abc", "-5", "12:zz"} {
		if _, err := Parse_serial(text); err == nil {
			t.Errorf("%q: an error", text)
		}
	}
}

func Test_validate_serial_refuses_garbage_without_calling(t *testing.T) {
	s, err := Open(gateway_directory(t, "api.example.com"), "Mtls-Gateway", "broker.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.Validate_serial(context.Background(), "0xnot-hex"); err == nil {
		t.Fatal("an error")
	}
	if s.Stats().Count != 0 {
		t.Fatal("no call was made")
	}
}

func Test_stats_count_what_clients_waited_for(t *testing.T) {
	s := &Service{}

	s.count(selfauthority.Fetch_Event{Duration: 100 * time.Millisecond})
	s.count(selfauthority.Fetch_Event{Duration: 300 * time.Millisecond})
	s.count(selfauthority.Fetch_Event{Duration: 5 * time.Second, Background: true}) // not counted

	stats := s.Stats()
	if stats.Count != 2 || stats.Last != 300*time.Millisecond || stats.Average != 200*time.Millisecond {
		t.Fatalf("two calls, average 200 ms: %+v", stats)
	}

	s.Reset_stats()
	if s.Stats() != (Stats{}) {
		t.Fatalf("reset: %+v", s.Stats())
	}
}

func Test_registry_is_safe_for_concurrent_use(t *testing.T) {
	r := New_registry()
	directory := gateway_directory(t, "api.example.com")

	first, err := Open(directory, "Mtls-Gateway", "broker.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	r.Put(first)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r.Get("api.example.com")
			r.All()
			r.Size()
		}()
		go func() {
			defer wg.Done()
			s, err := Open(directory, "Mtls-Gateway", "broker.test", 0)
			if err != nil {
				t.Error(err)
				return
			}
			r.Put(s) // replaces, and closes, the previous one
		}()
	}
	wg.Wait()

	if r.Size() != 1 || r.Get("api.example.com") == nil {
		t.Fatalf("one domain: %d", r.Size())
	}
	r.Delete("api.example.com")
	r.Delete("api.example.com") // nothing left: no effect
	if r.Size() != 0 || r.Get("api.example.com") != nil || len(r.All()) != 0 {
		t.Fatal("deleted")
	}
}

func Test_open_applies_the_risk_window(t *testing.T) {
	directory := gateway_directory(t, "api.example.com")

	s, err := Open(directory, "Mtls-Gateway", "broker.test", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.Perimeter.Windows().Risk_window; got != 10*time.Minute {
		t.Fatalf("configured risk window: %v", got)
	}

	d, err := Open(directory, "Mtls-Gateway", "broker.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := d.Perimeter.Windows().Risk_window; got != selfauthority.Default_cache_windows.Risk_window {
		t.Fatalf("default risk window: %v", got)
	}
}
