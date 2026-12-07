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
	"encoding/json"
	"log"
	"net/http"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

// validation_error is the answer of the validation endpoint when there is no profile to return.
// It has an outcome like a profile, so the Lua treats both the same way.
type validation_error struct {
	Outcome selfauthority.Outcome `json:"outcome"`
	Message string                `json:"message"`
}

/**
 * The validation endpoint for openresty (identityplus.lua): validates the client certificate whose
 * serial number is in X-Tls-Client-Serial (0x hex), for the domain in X-Requesting-Service, and
 * answers with the Identity Plus v2 profile as JSON. Always JSON, also on errors, with an outcome:
 * OK_ (valid), PB_ (a problem with the certificate) or ER_ (the validation failed).
 */
func handle_mtls_id_validation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "unsupported method: "+r.Method, http.StatusForbidden)
		return
	}

	serial := r.Header.Get("X-Tls-Client-Serial")
	target_service := r.Header.Get("X-Requesting-Service")

	if serial == "" || target_service == "" {
		write_validation(w, http.StatusBadRequest, validation_error{selfauthority.ER_0010_Insufficient_Reference_Information, "X-Tls-Client-Serial and X-Requesting-Service are required"})
		return
	}

	service := Manager_Service__.Services.Get(target_service)
	if service == nil {
		write_validation(w, http.StatusNotFound, validation_error{selfauthority.ER_0000_Undetermined_error, "No such service: " + target_service})
		return
	}

	profile, err := service.Validate_serial(r.Context(), serial)
	if err != nil {
		log.Printf("Validation of %s for %s failed: %v", serial, target_service, err)
		write_validation(w, http.StatusServiceUnavailable, validation_error{selfauthority.ER_0000_Undetermined_error, "Unable to validate the client certificate"})
		return
	}

	shared := *profile      // a copy: the cached profile is never modified
	shared.User_secret = "" // nginx has no use for it
	write_validation(w, http.StatusOK, shared)
}

// write_validation answers with a JSON body.
func write_validation(w http.ResponseWriter, status int, body any) {
	content, err := json.Marshal(body)
	if err != nil {
		status = http.StatusInternalServerError
		content = []byte(`{"outcome":"ER_0000_Undetermined_error","message":"unable to encode the answer"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(content)
}
