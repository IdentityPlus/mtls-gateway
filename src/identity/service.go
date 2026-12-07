/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Package identity connects the gateway to Identity Plus through the selfauthority library
// (github.com/IdentityPlus/mtls-selfauthority-go/v3): one Service per protected domain, each with
// its own agent, Perimeter and validation cache.
//
// A domain's identity directory (<data>/identity/<domain>) keeps the layout the gateway has
// always used, so existing identities load as they are:
//
//	<device name>.p12 | .password | .cer | .key       the domain's agent ID (client certificate)
//	service-id/<domain>.p12 | .password | .cer | .key the domain's service ID (server certificate)
//	service-id/identity-plus-root-ca.cer              the authorities that issue client IDs
package identity

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

// Service is the identity of one protected domain: its agent (the client certificate the gateway
// presents to Identity Plus for this domain), its service ID and the validation of its clients.
type Service struct {
	Domain    string
	Directory string

	Agent     *selfauthority.Selfauthority
	Perimeter *selfauthority.Perimeter

	store *selfauthority.Mem_Perimeter_KV_Store // private to this domain: roles differ per service

	stats_mu sync.Mutex
	stats    Stats
	total    time.Duration // sum of the counted latencies, for the average
	reset_at time.Time     // the last Clear_cache, or when the Service was opened
}

// Stats are the calls to Identity Plus that a client waited for: validations not answered from
// the cache, and explicit checks. Background refreshes are not counted.
type Stats struct {
	Last    time.Duration // the latest call
	Average time.Duration
	Count   int64
}

// Open loads a domain's identity from its directory, as left by Enroll (or by earlier versions
// of the gateway). The domain is the name of the service ID found in service-id/. risk_window is
// how long a validation is trusted before Identity Plus is asked again; 0 for the library's
// default (5 minutes).
func Open(directory string, device_name string, broker string, risk_window time.Duration) (*Service, error) {
	agent_wallet, err := selfauthority.Agent_wallet(directory, device_name)
	if err != nil {
		return nil, err
	}
	agent, err := selfauthority.New_selfauthority(agent_wallet, broker, nil)
	if err != nil {
		return nil, err
	}
	if !agent.Has_id() {
		agent.Close()
		return nil, fmt.Errorf("no agent ID %q in %s", device_name, directory)
	}

	service_wallet, err := selfauthority.Service_wallet(directory)
	if err != nil {
		agent.Close()
		return nil, err
	}
	service_id, err := service_wallet.Load()
	if err != nil || service_id == nil {
		agent.Close()
		if err == nil {
			err = errors.New("no service ID")
		}
		return nil, fmt.Errorf("unable to load the service ID in %s: %w", service_wallet.Folder(), err)
	}

	store := selfauthority.New_mem_perimeter_kv_store()
	perimeter, err := selfauthority.New_perimeter(agent, service_wallet, store, selfauthority.Cache_Windows{Risk_window: risk_window})
	if err != nil {
		agent.Close()
		return nil, err
	}

	s := &Service{
		Domain:    service_wallet.Name(),
		Directory: directory,
		Agent:     agent,
		Perimeter: perimeter,
		store:     store,
		reset_at:  time.Now(),
	}
	perimeter.On_fetch(s.count)
	return s, nil
}

// Enroll enrolls a new domain with an autoprovisioning token: it enrolls the agent in
// <data_directory>/identity/_, issues the service ID (which names the domain) and saves the trust
// chain, then moves the directory to <data_directory>/identity/<domain> and opens it there (see
// Open for risk_window). An existing directory for the same domain is replaced.
func Enroll(ctx context.Context, data_directory string, device_name string, broker string, token string, risk_window time.Duration) (*Service, error) {
	staging := filepath.Join(data_directory, "identity", "_")
	if err := os.RemoveAll(staging); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return nil, err
	}

	domain, err := enroll_in(ctx, staging, device_name, broker, token)
	if err != nil {
		return nil, err
	}

	target := filepath.Join(data_directory, "identity", domain)
	if err := os.RemoveAll(target); err != nil {
		return nil, err
	}
	if err := os.Rename(staging, target); err != nil {
		return nil, fmt.Errorf("unable to move the identity to %s: %w", target, err)
	}
	if err := os.MkdirAll(staging, 0o700); err != nil { // the next enrollment's working directory
		return nil, err
	}

	return Open(target, device_name, broker, risk_window)
}

// enroll_in does the enrollment in one directory and returns the domain.
func enroll_in(ctx context.Context, directory string, device_name string, broker string, token string) (string, error) {
	agent_wallet, err := selfauthority.Agent_wallet(directory, device_name)
	if err != nil {
		return "", err
	}
	agent, err := selfauthority.New_selfauthority(agent_wallet, broker, nil)
	if err != nil {
		return "", err
	}
	defer agent.Close()

	if _, err := agent.Enroll(ctx, token); err != nil {
		return "", err
	}

	service_wallet, err := selfauthority.Service_wallet(directory)
	if err != nil {
		return "", err
	}
	perimeter, err := selfauthority.New_perimeter(agent, service_wallet, nil, selfauthority.Cache_Windows{})
	if err != nil {
		return "", err
	}

	// renew, not issue: like the gateway's earlier forced issue, it always returns a new service
	// ID, also when the service already has one (issue would answer that none is due)
	service_id, err := perimeter.Renew_service_identity(ctx)
	if err != nil {
		return "", fmt.Errorf("the agent was enrolled, but the service ID was not issued: %w", err)
	}
	if service_id == nil {
		return "", errors.New("the agent was enrolled, but Identity Plus issued no service ID")
	}
	if _, err := perimeter.Get_trust_chain(ctx); err != nil {
		return "", fmt.Errorf("the service ID was issued, but the trust chain could not be saved: %w", err)
	}

	domain := service_id.Name
	if domain == "" || domain == "_" || strings.ContainsAny(domain, `/\`) || strings.Contains(domain, "..") {
		return "", fmt.Errorf("unexpected service name %q", domain)
	}
	return domain, nil
}

// Start_rotation keeps the agent ID and the service ID renewed: each is checked every `every`,
// and Identity Plus decides when a renewal is due. on_service_rotation is called, with the
// domain, after a new service ID was saved (reload the server certificate).
func (s *Service) Start_rotation(every time.Duration, on_service_rotation func(domain string)) error {
	if on_service_rotation != nil {
		s.Agent.On_rotation(func(event selfauthority.Rotation_Event, _ *selfauthority.MTLS_ID) {
			if event == selfauthority.SERVICE {
				on_service_rotation(s.Domain)
			}
		})
	}
	if err := s.Agent.Enable_autorotation(every); err != nil {
		return err
	}
	return s.Perimeter.Enable_autorotation(every)
}

// Close stops the rotations; the Service must not be used afterwards.
func (s *Service) Close() error {
	return s.Agent.Close()
}

// Validate returns the identity behind a client certificate, as this domain sees it; served
// from the cache when it can be. An error means the client must be refused (fail closed).
func (s *Service) Validate(ctx context.Context, certificate *x509.Certificate) (*selfauthority.Identity_Profile, error) {
	return s.Perimeter.Identity_profile_of(ctx, certificate)
}

// Validate_serial is Validate by serial number, as nginx passes it: hexadecimal with a 0x
// prefix (or with colons), or decimal.
func (s *Service) Validate_serial(ctx context.Context, serial string) (*selfauthority.Identity_Profile, error) {
	serial_number, err := Parse_serial(serial)
	if err != nil {
		return nil, err
	}
	return s.Perimeter.Identity_profile(ctx, serial_number)
}

// Check_latency asks Identity Plus now, skipping the cache, and caches the answer: an
// administrator's "validate now". It never falls back to the cache.
func (s *Service) Check_latency(ctx context.Context, certificate *x509.Certificate) (*selfauthority.Identity_Profile, error) {
	return s.Perimeter.Fresh_identity_profile_of(ctx, certificate)
}

// Clear_cache makes every cached validation of this domain stale.
func (s *Service) Clear_cache(ctx context.Context) error {
	if err := s.Perimeter.Invalidate_all(ctx); err != nil {
		return err
	}
	s.stats_mu.Lock()
	defer s.stats_mu.Unlock()
	s.reset_at = time.Now()
	return nil
}

// Last_reset is when the cache was last cleared, or when the Service was opened.
func (s *Service) Last_reset() time.Time {
	s.stats_mu.Lock()
	defer s.stats_mu.Unlock()
	return s.reset_at
}

// Stats returns the latency statistics of this domain's calls to Identity Plus.
func (s *Service) Stats() Stats {
	s.stats_mu.Lock()
	defer s.stats_mu.Unlock()
	return s.stats
}

// Reset_stats starts the statistics over.
func (s *Service) Reset_stats() {
	s.stats_mu.Lock()
	defer s.stats_mu.Unlock()
	s.stats = Stats{}
	s.total = 0
}

// Agent_certificate returns the agent's current client certificate.
func (s *Service) Agent_certificate() (*x509.Certificate, error) {
	id := s.Agent.Mtls_id()
	if id == nil {
		return nil, errors.New("no agent ID")
	}
	return id.X509_certificate()
}

// count records a call to Identity Plus; background refreshes are not counted.
func (s *Service) count(event selfauthority.Fetch_Event) {
	if event.Background {
		return
	}
	s.stats_mu.Lock()
	defer s.stats_mu.Unlock()
	s.stats.Count++
	s.stats.Last = event.Duration
	s.total += event.Duration
	s.stats.Average = s.total / time.Duration(s.stats.Count)
}

// Parse_serial reads a certificate serial number: hexadecimal with a 0x prefix (nginx's
// $ssl_client_serial with 0x added), hexadecimal with colons (AA:BB:CC), or decimal.
func Parse_serial(serial string) (*big.Int, error) {
	text := strings.TrimSpace(serial)

	base := 10
	switch {
	case strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X"):
		text, base = text[2:], 16
	case strings.Contains(text, ":"):
		text, base = strings.ReplaceAll(text, ":", ""), 16
	}

	serial_number, ok := new(big.Int).SetString(text, base)
	if !ok || text == "" || serial_number.Sign() < 0 {
		return nil, fmt.Errorf("invalid certificate serial number %q", serial)
	}
	return serial_number, nil
}
