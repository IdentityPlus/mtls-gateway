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
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"identity.plus/mtls-gw/files"
	"identity.plus/mtls-gw/global"
)

const LetsEncryptDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"

type AcmeDirectory struct {
	Meta struct {
		TermsOfService string `json:"termsOfService"`
	} `json:"meta"`
}

func FetchLets_Encrypt_ToS() string {
	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Get(LetsEncryptDirectoryURL)
	if err != nil {
		return "https://letsencrypt.org/"
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "https://letsencrypt.org/"
	}

	var directory AcmeDirectory
	if err := json.NewDecoder(resp.Body).Decode(&directory); err != nil {
		return "https://letsencrypt.org/"
	}

	if directory.Meta.TermsOfService == "" {
		return "https://letsencrypt.org/"
	}

	return directory.Meta.TermsOfService
}

func Issue_Lets_Encrypt_Cert(domain string, staging bool, force bool, dry_run bool) string {
	// letsencrypt certonly --agree-tos --non-interactive --no-autorenew --register-unsafely-without-email --webroot -w /var/mtls-gateway/letsencrypt/code.identityplus.org -d code.identityplus.org --test-cert
	webroot := global.Config__.DataDirectory + "/letsencrypt/" + domain + "/"
	os.MkdirAll(webroot+"service-id", 0755)

	args := []string{
		"certonly",
		"--agree-tos",
		"--non-interactive",
		"--no-autorenew",
		"--register-unsafely-without-email",
		"--webroot",
		"-w", webroot,
		"-d", domain,
	}

	if dry_run {
		args = append(args, "--dry-run")
	}

	if force {
		args = append(args, "--force-renewal")
	}

	if staging {
		args = append(args, "--test-cert")
	}

	cmd := exec.Command("certbot", args...)

	// The output goes to the logs and to a buffer, read after Wait. Writers (not pipes): Wait
	// returns only once all the output has been written, so the buffer is complete.
	var output bytes.Buffer
	certbot_output := io.MultiWriter(Log_Writer, &output)
	cmd.Stdout = certbot_output
	cmd.Stderr = certbot_output

	if err := cmd.Run(); err != nil {
		log.Printf("certbot failed for %s: %v", domain, err)
		return "Let's Encrypt Certbot failed. More details are available in the logs."
	}

	outStr := output.String()

	if strings.Contains(outStr, "Successfully received certificate") {

		// each file is replaced in one step (never half written), the key first and readable by
		// the gateway's user only
		target := global.Config__.DataDirectory + "/letsencrypt/" + domain + "/service-id/" + domain

		err := files.Copy_File_Atomically("/etc/letsencrypt/live/"+domain+"/privkey.pem", target+".key", 0o600)
		if err != nil {
			log.Printf("Unable to copy key file: %s", err.Error())
			return "Unable to copy key files. More details are available in the logs."
		}

		err = files.Copy_File_Atomically("/etc/letsencrypt/live/"+domain+"/fullchain.pem", target+".cer", 0o644)
		if err != nil {
			log.Printf("Unable to copy certificate file: %s", err.Error())
			return "Unable to copy certificate files. More details are available in the logs."
		}

		return "renewed"

	} else if strings.Contains(outStr, "Certificate not yet due for renewal") {

		return "Certificate renewal not necessary"

	} else if strings.Contains(outStr, "The dry run was successful") {

		return "success"

	} else {
		return "Let's Encrypt Certbot failed. More details are available in the logs."
	}

}
