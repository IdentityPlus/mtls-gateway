/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package handlers

import (
	"crypto/x509"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"

	"identity.plus/mtls-gw/global"
	"identity.plus/mtls-gw/identity"
	"identity.plus/mtls-gw/integrations"
)

// rotation_check is how often each domain's agent ID and service ID are checked; Identity Plus
// decides when a renewal is due.
const rotation_check = time.Hour

// reload_delay coalesces certificate rotations into one openresty reload: several domains
// rotating at about the same time cause one reload.
const reload_delay = 5 * time.Second

// Open_Service loads a domain's identity from <data>/identity/<domain> and registers it.
func (srv *Manager_Service) Open_Service(domain string) {
	directory := filepath.Join(global.Config__.DataDirectory, "identity", domain)

	service, err := identity.Open(directory, global.Config__.DeviceName, global.Config__.IdentityBroker, Risk_window())
	if err != nil {
		log.Printf("Unable to load the identity of %s: %v", domain, err)
		return
	}
	srv.Register_Service(service)
}

// Risk_window is how long a validation is trusted before Identity Plus is asked again: the
// "mTLS ID Cache TTL" of the configuration, in minutes; 0 (the library's default, 5 minutes) if
// it is not set.
func Risk_window() time.Duration {
	if global.Config__ == nil || global.Config__.MtlsIdTtl <= 0 {
		return 0
	}
	return time.Duration(global.Config__.MtlsIdTtl) * time.Minute
}

// Register_Service adds a domain's identity to the gateway and starts its rotations.
func (srv *Manager_Service) Register_Service(service *identity.Service) {
	srv.Services.Put(service)

	if err := service.Start_rotation(rotation_check, srv.on_service_rotation); err != nil {
		log.Printf("Unable to start the ID rotation of %s: %v", service.Domain, err)
	}

	srv.mu.Lock()
	srv.configuration_files = nil
	srv.mu.Unlock()

	log.Printf("Registered the identity of %s", service.Domain)
}

// on_service_rotation runs after a new service ID was saved: the server certificate is reloaded
// and openresty restarted, once for rotations close together.
func (srv *Manager_Service) on_service_rotation(domain string) {
	log.Printf("Service ID of %s rotated", domain)
	srv.Reload_Certificate(domain)
	srv.request_reload()
}

// request_reload asks for an openresty reload, after reload_delay; requests in the meantime
// are folded into the same reload.
func (srv *Manager_Service) request_reload() {
	srv.reload_mu.Lock()
	defer srv.reload_mu.Unlock()

	if srv.reload_timer != nil {
		return // one is already pending
	}
	srv.reload_timer = time.AfterFunc(reload_delay, func() {
		srv.reload_mu.Lock()
		srv.reload_timer = nil
		srv.reload_mu.Unlock()

		srv.Start_Openresty()
	})
}

// profile_roles returns the client's roles in this service, translated to the local names
// configured for it. The cached profile is never modified.
func profile_roles(profile *selfauthority.Identity_Profile, http_config integrations.Http) []string {
	if profile == nil {
		return nil
	}

	roles := make([]string, len(profile.Service_roles))
	for i, role := range profile.Service_roles {
		roles[i] = role
		for _, mapping := range http_config.Translator.Mappings {
			if strings.EqualFold(role, mapping.Canonical) {
				roles[i] = mapping.Local
			}
		}
	}
	return roles
}

// agent_names returns the name and the type of the agent a client certificate belongs to: its
// common name and first organizational unit.
func agent_names(certificate *x509.Certificate) (string, string) {
	if certificate == nil {
		return "", ""
	}
	agent_type := ""
	if len(certificate.Subject.OrganizationalUnit) > 0 {
		agent_type = certificate.Subject.OrganizationalUnit[0]
	}
	return certificate.Subject.CommonName, agent_type
}

// no_profile stands in for a validation that failed, so pages can still be shown.
var no_profile = &selfauthority.Identity_Profile{}

// shown returns the profile, or an empty one if there is none.
func shown(profile *selfauthority.Identity_Profile) *selfauthority.Identity_Profile {
	if profile == nil {
		return no_profile
	}
	return profile
}

// org_reference is the client's organization, as the pages show it.
func org_reference(profile *selfauthority.Identity_Profile) string {
	if profile == nil || profile.Organizational_reference == "" {
		return "- not assigned -"
	}
	return profile.Organizational_reference
}

// since describes how long ago something happened, for the pages: "3m ago".
func since(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return (time.Since(t).Round(time.Second)).String() + " ago"
}

// reload_state keeps the pending openresty reload.
type reload_state struct {
	reload_mu    sync.Mutex
	reload_timer *time.Timer
}
