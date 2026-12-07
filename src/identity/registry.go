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
	"sort"
	"sync"
)

// Registry holds the Service of every protected domain. It is safe for concurrent use: every
// validation request reads it while the administration adds and removes domains.
type Registry struct {
	mu       sync.RWMutex
	services map[string]*Service
}

// New_registry returns an empty registry.
func New_registry() *Registry {
	return &Registry{services: make(map[string]*Service)}
}

// Get returns the Service of a domain, or nil.
func (r *Registry) Get(domain string) *Service {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.services[domain]
}

// Put adds a Service, under its domain. A Service it replaces is closed (its rotations stop).
func (r *Registry) Put(s *Service) {
	r.mu.Lock()
	previous := r.services[s.Domain]
	r.services[s.Domain] = s
	r.mu.Unlock()

	if previous != nil && previous != s {
		previous.Close()
	}
}

// Delete removes and closes the Service of a domain, if there is one.
func (r *Registry) Delete(domain string) {
	r.mu.Lock()
	previous := r.services[domain]
	delete(r.services, domain)
	r.mu.Unlock()

	if previous != nil {
		previous.Close()
	}
}

// All returns every Service, by domain.
func (r *Registry) All() []*Service {
	r.mu.RLock()
	defer r.mu.RUnlock()

	all := make([]*Service, 0, len(r.services))
	for _, s := range r.services {
		all = append(all, s)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Domain < all[j].Domain })
	return all
}

// Size is the number of domains.
func (r *Registry) Size() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.services)
}
