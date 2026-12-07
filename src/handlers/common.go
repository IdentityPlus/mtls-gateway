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
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"

	"identity.plus/mtls-gw/global"
)

func List_Service_Configurations() ([]string, error) {
	// Directory containing the files
	dir := global.Config__.DataDirectory + "/services"

	// Read all files in the directory
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("error reading directory: %v", err)
	}

	// Array to store the resulting filenames
	var serviceFiles []string

	// Loop over the files and process them
	for _, file := range files {
		filename := file.Name()

		if strings.HasSuffix(filename, ".yaml") {
			serviceFiles = append(serviceFiles, filename[:len(filename)-len(".yaml")])
		}
	}

	return serviceFiles, nil
}

// Helper to create random strings
func randomToken(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		// pick a secure random index
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			panic(err) // or handle gracefully
		}
		b[i] = letters[num.Int64()]
	}
	return string(b)
}

func pre_process_request(r *http.Request, verbose bool) error {
	// Parse form (includes query params + POST form data)
	if err := r.ParseForm(); err != nil {
		log.Printf("error parsing request parameters: %s", err.Error())
		return err
	}

	if verbose {
		log.Printf("\n=== Request Info ===\n")
		log.Printf("Method: %s\n", r.Method)
		log.Printf("URL: %s\n", r.URL.String())
		log.Printf("RemoteAddr: %s\n", r.RemoteAddr)

		log.Println("=== Request Headers ===")
		for name, values := range r.Header {
			for _, v := range values {
				log.Printf("%s: %s\n", name, v)
			}
		}

		log.Println("\n=== Request Parameters ===")
		for key, values := range r.Form {
			for _, v := range values {
				log.Printf("%s = %s\n", key, v)
			}
		}
	}

	return nil
}
