/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package main

import (
	"crypto/x509"
	"log"
	"os"
	"strings"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"

	"identity.plus/mtls-gw/global"
	"identity.plus/mtls-gw/handlers"
	"identity.plus/mtls-gw/utils"
)

func update_certificates() bool {
	restart_openresty := false

	// Identity Plus agent IDs (client certificates) and service IDs (server certificates) are
	// rotated by each domain's own autorotation, which reloads openresty when a service ID changes.

	// update Let's Encrypt Server Certificates
	if true {
		for _, domain := range handlers.Manager_Service__.Get_Configurations() {
			log.Printf("trying to update Let's Encrypt certificate for: %s", domain)

			config := handlers.Manager_Service__.Get_Service_Config(domain)
			if strings.Contains(config.Service.Authority, "letsencrypt") {

				sv_certificate := handlers.Manager_Service__.Get_Service_Certificate(domain, config, false)

				force := false
				if sv_certificate != nil {
					x509_cert, _ := x509.ParseCertificate(sv_certificate.Certificate[0])
					sv_renewal_due := utils.Compute_Renewal_Timeline(x509_cert)
					if sv_renewal_due <= 0 {
						force = true
					}
				}

				result := utils.Issue_Lets_Encrypt_Cert(domain, config.Service.Authority == "letsencrypt-staging", force, false)

				if result == "renewed" {
					restart_openresty = true
				}
			}
		}
	} else {
		log.Printf("Let'sencrypt renewal disabled !!!!!!\n")
	}

	currentTime := time.Now()
	handlers.Manager_Service__.Updated = currentTime.Format("2006-01-02 15:04:05")

	return restart_openresty
}

func certificate_update_service() {
	log.Printf("Starting certificate update service ...")

	// sleep one minute to allow for system boot
	time.Sleep(1 * time.Minute)

	for {

		if update_certificates() {
			handlers.Manager_Service__.Start_Openresty()
		}

		// sleep half a day - Let's Encrypt recommends twice a day update attempt
		time.Sleep(12 * time.Hour)
		// time.Sleep(1 * time.Minute)
	}
}

func main() {

	config_file := "/etc/mtls-gateway/config.yaml"
	if len(os.Args) > 1 {
		config_file = os.Args[1]
	}

	global.Load_Config(config_file)

	err := os.MkdirAll(global.Config__.DataDirectory+"/logs", 0755)
	if err != nil {
		log.Printf("Unable to create log directory: %s", err)
		return
	}

	utils.Log_Writer, _ = utils.NewDailyRotatingWriter(global.Config__.DataDirectory + "/logs")
	log.SetOutput(utils.Log_Writer)

	log.Printf("-----------------------------------------------------------------\n")
	log.Printf("Gateway %s starting (selfauthority library %s, Identity Plus REST API %s)...\n", global.Version, selfauthority.Version, selfauthority.Api_version)
	log.Printf("Configuration file: %s", global.Config_File)
	log.Printf("Working directory:%s\n", global.Config__.DataDirectory)
	log.Printf("Logging directory:%s/logs\n", global.Config__.DataDirectory)
	local_ip, _ := utils.Get_Local_Private_IP()
	log.Printf("Local Private IP Address is: %s\n", local_ip)
	if strings.HasPrefix(global.Config__.LocalAuthenticatorEndpoint, "$") {
		global.Config__.LocalAuthenticatorEndpoint = local_ip + global.Config__.LocalAuthenticatorEndpoint[len("$PRIVATE_IP"):]
		global.Config__.Save(config_file)
	}

	go utils.Log_Writer.Log_Eraser_Process()

	identities := handlers.Manager_Service__.Get_Configurations()

	for _, id_dir := range identities {
		handlers.Manager_Service__.Open_Service(id_dir)
		global.Intialized = true
	}

	if global.Intialized {
		go handlers.Manager_Service__.Start()
	}

	go handlers.Initialization_Service__.Start()
	go handlers.Validation_Service__.Start()

	handlers.Manager_Service__.Start_Openresty()

	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic: %v", r)
			handlers.Manager_Service__.Kill_Openresty()
		}
	}()

	certificate_update_service()
}
