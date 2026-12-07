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
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"

	"identity.plus/mtls-gw/global"
	"identity.plus/mtls-gw/identity"
	"identity.plus/mtls-gw/integrations"
	"identity.plus/mtls-gw/utils"

	// "path/filepath"
	"io"
	"os"
	"os/exec"

	// "bytes"
	"sync"
	"syscall"
)

type Manager_Service struct {
	Services            *identity.Registry // the identity of every protected domain
	certificates        map[string]*tls.Certificate
	certificates_mu     sync.Mutex // guards certificates
	server              *http.Server
	running             bool
	mu                  sync.Mutex
	openresty           *exec.Cmd
	openresty_mu        sync.Mutex // guards openresty
	Updated             string
	configuration_files []string
	managed_services    map[string]*integrations.ServiceConfig

	reload_state
}

var Manager_Service__ = Manager_Service{
	Services:         identity.New_registry(),
	managed_services: make(map[string]*integrations.ServiceConfig),
	running:          false,
}

func (srv *Manager_Service) Delete_Service(domain string) string {
	srv.Services.Delete(domain) // also stops its rotations

	srv.mu.Lock()
	delete(srv.managed_services, domain)
	srv.mu.Unlock()

	srv.certificates_mu.Lock()
	delete(srv.certificates, domain)
	srv.certificates_mu.Unlock()

	log.Printf("Deleting identity ...")
	os.RemoveAll(filepath.Join(global.Config__.DataDirectory, "identity", domain))
	log.Printf("Deleting configuration ...")
	os.RemoveAll(filepath.Join(global.Config__.DataDirectory, "services", domain+".yaml"))
	log.Printf("Deleting proxy http configurations ...")
	os.RemoveAll(filepath.Join(global.Config__.DataDirectory, "conf", "http", domain+".conf"))
	log.Printf("Deleting proxy tcp configurations ...")
	os.RemoveAll(filepath.Join(global.Config__.DataDirectory, "conf", "tcp", domain+".conf"))

	srv.configuration_files = nil

	return ""
}

func (srv *Manager_Service) Get_Configurations() []string {
	srv.mu.Lock()
	defer srv.mu.Unlock()

	if len(srv.configuration_files) == 0 {
		srv.configuration_files, _ = List_Service_Configurations()
	}

	return srv.configuration_files
}

func (srv *Manager_Service) Running() bool {
	return srv.running
}

func escape_slash(path string) string {
	re := regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
	return re.ReplaceAllString(path, "-")
}

func (srv *Manager_Service) authenticate_client(domain string, cert *x509.Certificate) bool {
	log.Printf("authenticating: %s", domain)

	service := srv.Services.Get(domain)
	if service == nil {
		log.Printf("Access denied to mTLS ID: {SN: %s, Agent: \"%s\"}: no identity for %s\n", cert.SerialNumber.String(), cert.Subject.CommonName, domain)
		return false
	}

	device_name, device_type := agent_names(cert)

	profile, err := service.Validate(context.Background(), cert)
	if err != nil {
		log.Printf("Access denied to mTLS ID: {SN: %s, Agent: \"%s\"} on account of: %v\n", cert.SerialNumber.String(), device_name, err)
		return false
	}
	if !profile.Outcome.Is_ok() {
		log.Printf("Access denied to mTLS ID: {SN: %s, Agent: \"%s\"} on account of: %s\n", cert.SerialNumber.String(), device_name, profile.Outcome)
		return false
	}

	var roles = ""
	var allowed = false

	for _, role := range profile.Service_roles {

		if len(roles) > 0 {
			roles = roles + ", "
		}
		roles = roles + "\"" + role + "\""

		for _, allowed_role := range global.Config__.RolesAllowed {
			if !allowed && role == allowed_role {
				allowed = true
			}
		}
	}

	if allowed {
		log.Printf("Access Granted: {domain: \"%s\", mTLS ID: %s, Agent: \"%s/%s\", Org-ID: \"%s\", Roles: [%s]}\n", domain, cert.SerialNumber.String(), device_name, device_type, profile.Organizational_reference, roles)
		return true
	} else {
		log.Printf("Access Denied: {domain: \"%s\", mTLS ID: %s, Agent: \"%s/%s\", Org-ID: \"%s\", Roles: [%s]}\n", domain, cert.SerialNumber.String(), device_name, device_type, profile.Organizational_reference, roles)
		return false
	}
}

func (srv *Manager_Service) Reload_Certificate(domain string) {
	srv.get_gateway_certificate(domain, true)
}

func (srv *Manager_Service) get_gateway_certificate(domain string, no_cache bool) *tls.Certificate {
	srv.certificates_mu.Lock()
	defer srv.certificates_mu.Unlock()

	if srv.certificates == nil {
		srv.certificates = make(map[string]*tls.Certificate)
	}

	cert := srv.certificates[domain]

	if cert != nil && !no_cache {
		return cert
	}

	// Load the server certificate and key
	loaded_cert, err := tls.LoadX509KeyPair(
		global.Config__.DataDirectory+"/identity/"+domain+"/service-id/"+domain+".cer",
		global.Config__.DataDirectory+"/identity/"+domain+"/service-id/"+domain+".key")

	if err != nil {
		log.Printf("Failed to load server certificate and key: %v", err)
		return cert // keep serving the previous one, if any
	}

	srv.certificates[domain] = &loaded_cert

	return &loaded_cert
}

func (srv *Manager_Service) Get_Service_Certificate(domain string, config integrations.ServiceConfig, no_cache bool) *tls.Certificate {
	if !strings.Contains(config.Service.Authority, "letsencrypt") {
		return srv.get_gateway_certificate(domain, no_cache)
	}

	// Load the server certificate and key
	loaded_cert, err := tls.LoadX509KeyPair(
		global.Config__.DataDirectory+"/letsencrypt/"+domain+"/service-id/"+domain+".cer",
		global.Config__.DataDirectory+"/letsencrypt/"+domain+"/service-id/"+domain+".key")

	if err != nil {
		log.Printf("Failed to load server certificate and key: %v", err)
		return nil
	}

	return &loaded_cert
}

func (srv *Manager_Service) load_TLS_config() *tls.Config {
	identities := srv.Get_Configurations()

	caCert, err := os.ReadFile(global.Config__.DataDirectory + "/identity/" + identities[0] + "/service-id/identity-plus-root-ca.cer")
	if err != nil {
		log.Fatalf("Failed to read CA certificate: %v", err)
	}

	// Create a certificate pool with the CA certificate
	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCert)

	tlsConfig := &tls.Config{
		// Dynamically retrieve certificates again in this specific config, if needed
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return srv.get_gateway_certificate(chi.ServerName, false), nil
		},
		// CA certificate pool
		ClientCAs: caCertPool,
		// Require client certificate
		ClientAuth: tls.RequireAnyClientCert,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			// Capture the SNI (domain name)
			domain := chi.ServerName

			// Return a new TLS config with the necessary certificates
			return &tls.Config{
				// Dynamically retrieve certificates again in this specific config, if needed
				GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return srv.get_gateway_certificate(domain, false), nil
				},
				ClientCAs:  caCertPool,               // CA certificate pool
				ClientAuth: tls.RequireAnyClientCert, // Require client certificate
				VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
					// Parse the client's certificate from the raw bytes
					cert, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return fmt.Errorf("failed to parse client certificate: %v", err)
					}

					// Pass the domain (SNI) and certificate to the custom authentication function
					if !srv.authenticate_client(domain, cert) {
						return fmt.Errorf("client certificate authentication failed for domain: %s", domain)
					}

					return nil
				},
			}, nil
		},
	}

	return tlsConfig
}

func render_page(w http.ResponseWriter, tmpl string, data interface{}) {
	tmplPath := fmt.Sprintf("./webapp/templates/%s.html", tmpl)

	// Create the FuncMap before parsing the template files
	funcMap := template.FuncMap{
		"join":     utils.Join,
		"deslash":  escape_slash,
		"contains": strings.Contains,
	}

	// Parse templates and apply FuncMap
	parsedTemplate := template.Must(template.New("main").Funcs(funcMap).ParseFiles(
		"./webapp/templates/main.html",
		"./webapp/templates/header.html",
		tmplPath,
	))

	// Execute the template
	err := parsedTemplate.ExecuteTemplate(w, "main", data)
	if err != nil {
		http.Error(w, "Error rendering template", http.StatusInternalServerError)
		log.Printf("Error rendering template %s: %v\n", tmpl, err)
	}
}

func (srv *Manager_Service) Start() {

	// prevent running multiple times
	srv.mu.Lock()

	if srv.running {
		defer srv.mu.Unlock()
		return

	} else {
		srv.running = true
		srv.mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("webapp/static"))))
	mux.HandleFunc("/", srv.handle_overview)
	mux.HandleFunc("/download-ca", handle_download_ca)
	mux.HandleFunc("/manage-perimeters/", srv.handle_manage_perimeters)
	mux.HandleFunc("/perimeter/", srv.handle_perimeter)
	mux.HandleFunc("/access-control/", srv.handle_access_control)
	mux.HandleFunc("/tcp-config/", srv.handle_tcp_config)
	mux.HandleFunc("/http-config/", srv.handle_http_config)
	mux.HandleFunc("/admin", srv.handle_admin)
	mux.HandleFunc("/logs", srv.handle_logs)
	mux.HandleFunc("/view-log", srv.handle_log_view)
	mux.HandleFunc("/dl-log-file", srv.handle_download_log_file)

	tlsConfig := srv.load_TLS_config()

	// Create the HTTPS server with custom TLS configuration
	srv.server = &http.Server{
		Addr:      "0.0.0.0:" + strconv.Itoa(global.Config__.AdminOperatingPort),
		Handler:   mux,
		TLSConfig: tlsConfig,
	}

	global.Stats__.LaunchTime = time.Now()
	for _, service := range srv.Services.All() {
		service.Reset_stats()
	}

	log.Printf("Starting mTLS Gateway Manager service on port (https://%s:%v) with Identity Plus mTLS-based client authentication...\n", "0.0.0.0", global.Config__.AdminOperatingPort)
	err := srv.server.ListenAndServeTLS("", "") // Empty strings to use certificates from TLSConfig
	if err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

func (srv *Manager_Service) handle_manage_perimeters(w http.ResponseWriter, r *http.Request) {
	op_domain := r.Host
	if i := strings.Index(op_domain, ":"); i != -1 {
		op_domain = op_domain[:i]
	}

	var error_msg = ""
	var new_domain = ""
	var host_ip = ""

	ips, _ := net.LookupIP(op_domain)

	if len(ips) > 0 {
		host_ip = ips[0].String()
	}
	var new_service *identity.Service

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			error_msg = "Unable to parse form"
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("token") != "" {
			new_service, error_msg = Enroll(r.Context(), r.FormValue("token"))

			if new_service != nil {
				new_domain = new_service.Domain
				srv.Register_Service(new_service)
				srv.Get_Service_Config(new_domain) // writes the default configuration of the new domain
			}
		} else if r.FormValue("action") == "remove-perimeter" {
			domain := r.FormValue("domain")
			log.Printf("Deleting perimeter \"%s\"\n", domain)
			srv.Delete_Service(domain)
			srv.Start_Openresty()
		} else {
			error_msg = "no action specified"
		}
	}

	service_fonfigs := srv.Get_Configurations()
	config := srv.Get_Service_Config(op_domain)

	render_page(w, "new-service", map[string]interface{}{
		"Cfg":          global.Config__,
		"Domain":       op_domain,
		"Title":        "new.perimeter...",
		"Host_IP":      host_ip,
		"SRV_Port":     global.Config__.AdminPort,
		"Error":        error_msg,
		"Destination":  new_domain,
		"Service":      config.Service,
		"Port":         global.Config__.AdminPort,
		"CurrentPage":  "New mTLS Perimeter",
		"DynamicPages": service_fonfigs,
	})
}

func atoi(s string, def int) int {
	if i, err := strconv.Atoi(s); err == nil {
		return i
	}

	return def
}

func handle_actions(action string, r *http.Request) string {
	if action == "lights-on-off" {

		if global.Config__.Theme == "dark" {
			global.Config__.Theme = "light"
		} else {
			global.Config__.Theme = "dark"
		}

		error := global.Config__.Save(global.Config_File)
		if error != nil {
			return error.Error()
		}

	}

	return ""
}

func (srv *Manager_Service) handle_admin(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()
	op_domain := r.Host
	if i := strings.Index(op_domain, ":"); i != -1 {
		op_domain = op_domain[:i]
	}
	config := srv.Get_Service_Config(op_domain)
	var error_msg = ""

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			error_msg = "Unable to parse form"
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "edit-config" {

			ttl, _ := strconv.Atoi(r.FormValue("mtls_id_ttl"))
			if ttl <= 0 {
				ttl = 5
			}

			// a copy of the current configuration, so the settings this form does not show
			// (theme, log retention...) are kept
			new_cfg := *global.Config__
			new_cfg.ApplicationPort = atoi(r.FormValue("application_port"), global.Config__.ApplicationPort)
			new_cfg.ApplicationOperatingPort = atoi(r.FormValue("application_operating_port"), global.Config__.ApplicationOperatingPort)
			new_cfg.AdminPort = atoi(r.FormValue("admin_port"), global.Config__.AdminPort)
			new_cfg.AdminOperatingPort = atoi(r.FormValue("admin_operating_port"), global.Config__.AdminOperatingPort)
			new_cfg.LocalAuthenticatorEndpoint = r.FormValue("local_authenticator_endpoint")
			new_cfg.AuthenticatorOperatingPort = atoi(r.FormValue("authenticator_operating_port"), global.Config__.AuthenticatorOperatingPort)
			new_cfg.MtlsIdTtl = ttl
			new_cfg.Resolvers = strings.FieldsFunc(r.FormValue("resolvers"), func(c rune) bool {
				return c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r'
			})

			global.Config__ = &new_cfg

			error := global.Config__.Save(global.Config_File)
			if error != nil {
				error_msg = error.Error()
			}

		} else if r.FormValue("action") == "restart" {
			defer func() {
				time.Sleep(500 * time.Millisecond)
				os.Exit(0)
			}()

		} else {
			error_msg = "no action specified"
		}
	}

	render_page(w, "admin", map[string]interface{}{
		"Cfg":          global.Config__,
		"CurrentPage":  "Admin",
		"Domain":       op_domain,
		"Title":        "gateway admin - all services",
		"Version":      global.Version,
		"Library":      selfauthority.Version + ", Identity Plus REST API " + selfauthority.Api_version,
		"SRV_Port":     global.Config__.AdminPort,
		"Port":         global.Config__.ApplicationPort,
		"Error":        error_msg,
		"Service":      config.Service,
		"DynamicPages": service_fonfigs,
		"Config":       global.Config__,
	})

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (srv *Manager_Service) handle_download_log_file(w http.ResponseWriter, r *http.Request) {
	var log_content = ""

	err := r.ParseForm()
	if err != nil {
		log_content = "Unable to parse form"
	}

	if log_content == "" && r.FormValue("file") != "" {
		log_content, _ = utils.Log_Writer.Tail(r.FormValue("file"), int64(atoi(r.FormValue("pos"), 0)))
	}

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)

	_, err = w.Write([]byte(log_content))

	if err != nil {
		log.Printf("Error writing response: %v", err)
	}
}

func (srv *Manager_Service) handle_logs(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()
	op_domain := r.Host
	if i := strings.Index(op_domain, ":"); i != -1 {
		op_domain = op_domain[:i]
	}
	config := srv.Get_Service_Config(op_domain)
	var error_msg = ""

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			error_msg = "Unable to parse form"
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "edit-config" {
			global.Config__.Verbose = r.FormValue("verbose") == "on"
			global.Config__.Log_Retention = atoi(r.FormValue("log-retention"), global.Config__.Log_Retention)

			error := global.Config__.Save(global.Config_File)
			if error != nil {
				error_msg = error.Error()
			}

		} else if r.FormValue("action") == "delete" {
			for key := range r.Form {
				if strings.HasPrefix(key, "tick-") {
					f := key[len("tick-"):]
					log.Println("Deleting: " + f)
					error_msg = utils.Log_Writer.Delete(f)
				}
			}
		} else {
			error_msg = "no action specified"
		}
	}

	log_files, _ := utils.Log_Writer.List()

	render_page(w, "logs", map[string]interface{}{
		"Cfg":          global.Config__,
		"CurrentPage":  "Logs",
		"Domain":       op_domain,
		"Title":        "gateway logs - all services",
		"SRV_Port":     global.Config__.AdminPort,
		"Port":         global.Config__.ApplicationPort,
		"PageError":    error_msg,
		"Service":      config.Service,
		"DynamicPages": service_fonfigs,
		"Config":       global.Config__,
		"Files":        log_files,
		"Log_File":     log_files[0],
	})

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (srv *Manager_Service) handle_log_view(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()
	op_domain := r.Host
	if i := strings.Index(op_domain, ":"); i != -1 {
		op_domain = op_domain[:i]
	}
	config := srv.Get_Service_Config(op_domain)
	var error_msg = ""

	err := r.ParseForm()
	if err != nil {
		error_msg = "Unable to parse form"
	}

	handle_actions(r.FormValue("action"), r)

	render_page(w, "view-log", map[string]interface{}{
		"Cfg":          global.Config__,
		"CurrentPage":  "View Log",
		"Title":        "gateway log - " + r.FormValue("file") + " - all services",
		"Domain":       op_domain,
		"SRV_Port":     global.Config__.AdminPort,
		"Port":         global.Config__.ApplicationPort,
		"PageError":    error_msg,
		"Service":      config.Service,
		"DynamicPages": service_fonfigs,
		"Config":       global.Config__,
		"Log_File":     r.FormValue("file"),
	})

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (srv *Manager_Service) handle_overview(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()
	domain := r.Host
	if i := strings.Index(domain, ":"); i != -1 {
		domain = domain[:i]
	}
	config := srv.Get_Service_Config(domain)

	var profile *selfauthority.Identity_Profile
	var client_serial, srv_agent_name, renewal_due, expires, page_error string
	var age, gw_age int

	service := srv.Services.Get(domain)
	if service == nil {
		http.Error(w, "No identity for "+domain, http.StatusNotFound)
		return
	}

	cert := r.TLS.PeerCertificates[0]
	device_name, device_type := agent_names(cert)
	validated := false

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, "Unable to parse form", http.StatusBadRequest)
			return
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "Check Latency" {
			var err error
			if profile, err = service.Check_latency(r.Context(), cert); err != nil {
				page_error = err.Error()
			}
			validated = true

		} else if r.FormValue("action") == "Clear Cache" {
			if err := service.Clear_cache(r.Context()); err != nil {
				page_error = err.Error()
			}

		} else if r.FormValue("action") == "rotate-client" {
			if _, err := service.Agent.Renew(r.Context()); err != nil {
				page_error = err.Error()
			}

		} else if r.FormValue("action") == "rotate-service" {
			// the rotation listener reloads the certificate and openresty
			if _, err := service.Perimeter.Renew_service_identity(r.Context()); err != nil {
				page_error = err.Error()
			}
			srv.get_gateway_certificate(domain, true)

		} else {
			log.Printf("unknown action: %s", r.FormValue("action"))
		}
	}

	if !validated {
		var err error
		if profile, err = service.Validate(r.Context(), cert); err != nil && page_error == "" {
			page_error = "Unable to validate your certificate: " + err.Error()
		}
	}
	profile = shown(profile)

	x509_cert, no_cc_err := service.Agent_certificate()
	if no_cc_err == nil {
		client_serial = x509_cert.SerialNumber.String()
		srv_agent_name = x509_cert.Subject.CommonName
		expires = x509_cert.NotAfter.Format("2006-01-02 15:04:05 MST")
		age = max(1, int(time.Since(x509_cert.NotBefore).Hours()*100/x509_cert.NotAfter.Sub(x509_cert.NotBefore).Hours()))
		renewal_due = strconv.Itoa(utils.Compute_Renewal_Timeline(x509_cert)) + " days"

	} else {
		srv_agent_name = no_cc_err.Error()
	}

	gw_certificate := srv.get_gateway_certificate(domain, false)
	if gw_certificate == nil || len(gw_certificate.Certificate) == 0 {
		http.Error(w, "No server certificate for "+domain, http.StatusInternalServerError)
		return
	}
	x509_cert, _ = x509.ParseCertificate(gw_certificate.Certificate[0])
	gw_agent_name := x509_cert.Subject.CommonName
	gw_expires := x509_cert.NotAfter.Format("2006-01-02 15:04:05 MST")
	gw_serial := x509_cert.SerialNumber.String()
	gw_renewal_due := strconv.Itoa(utils.Compute_Renewal_Timeline(x509_cert)) + " days"
	gw_age = max(1, int(time.Since(x509_cert.NotBefore).Hours()*100/x509_cert.NotAfter.Sub(x509_cert.NotBefore).Hours()))

	render_page(w, "overview", map[string]interface{}{
		"Cfg":             global.Config__,
		"CurrentPage":     "Overview",
		"SRV_Port":        global.Config__.AdminPort,
		"Port":            global.Config__.ApplicationPort,
		"DynamicPages":    service_fonfigs,
		"CacheReset":      since(service.Last_reset()),
		"Domain":          domain,
		"Title":           domain,
		"Latency":         service.Stats().Last.Milliseconds(),
		"AvgLatency":      service.Stats().Average.Milliseconds(),
		"ValidationCount": service.Stats().Count,
		"UpTime":          utils.FormatDuration(global.Stats__.LaunchTime, time.Now()),
		"MtlsID":          cert.SerialNumber.String(),
		"AgentName":       device_name,
		"Service":         config.Service,
		"AgentType":       device_type,
		"OrgID":           org_reference(profile),
		"OrgName":         profile.Organizational_name,
		"OrgEmail":        profile.Organizational_email,
		"OrgRoles":        profile.Service_roles,
		"Updated":         srv.Updated,

		"Age":              age,
		"ClientSerial":     client_serial,
		"ServiceAgentName": srv_agent_name,
		"Expires":          expires,
		"RenewalDue":       renewal_due,

		"ServerAge":        gw_age,
		"ServerSerial":     gw_serial,
		"ServerCN":         gw_agent_name,
		"ServerExpires":    gw_expires,
		"ServerRenewalDue": gw_renewal_due,
		"Issuer":           "Identity Plus Self-Authority",

		"PageError": page_error,
	})
}

func (srv *Manager_Service) handle_perimeter(w http.ResponseWriter, r *http.Request) {
	domain := r.Host
	if i := strings.Index(domain, ":"); i != -1 {
		domain = domain[:i]
	}
	page_error := ""
	service_fonfigs := srv.Get_Configurations()
	config := srv.Get_Service_Config(domain)
	test_successful := "false"

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, "Unable to parse form", http.StatusBadRequest)
			return
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "edit-interface" {
			new_port, _ := strconv.Atoi(r.FormValue("port"))
			port_conflict := srv.Check_Port_Conflict(domain, config, r.FormValue("mode"), new_port)
			if port_conflict == "" {
				config.Service.Port = new_port
				config.Service.Mode = r.FormValue("mode")
				config.Service.Authority = r.FormValue("authority")

				page_error = srv.update_service_config(domain, config)
			} else {
				page_error = "Port \"" + r.FormValue("port") + "\" is already occupied by \"" + port_conflict + "\"! Same port is only possible via SNI for HTTP services. Multiple TCP/stream services or a mix of HTTP & stream on the same port results in port conflict."
			}

		} else if r.FormValue("action") == "add-worker" {
			config.Service.Upstream.Workers = append(config.Service.Upstream.Workers, r.FormValue("worker"))

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "remove-worker" {
			workers := config.Service.Upstream.Workers
			for i, worker := range workers {
				if worker == r.FormValue("worker") {
					config.Service.Upstream.Workers = append(workers[:i], workers[i+1:]...)
					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "issue-letsencrypt" {
			result := utils.Issue_Lets_Encrypt_Cert(domain, config.Service.Authority == "letsencrypt-staging", false, false)

			if result != "renewed" {
				page_error = result
			} else {
				page_error = srv.update_service_config(domain, config)
			}

		} else if r.FormValue("action") == "renew-letsencrypt" {
			result := utils.Issue_Lets_Encrypt_Cert(domain, config.Service.Authority == "letsencrypt-staging", true, false)

			if result != "renewed" {
				page_error = result
			} else {
				page_error = srv.update_service_config(domain, config)
			}

		} else if r.FormValue("action") == "test-letsencrypt" {
			result := utils.Issue_Lets_Encrypt_Cert(domain, config.Service.Authority == "letsencrypt-staging", false, true)

			if result != "success" {
				page_error = result
			} else {
				test_successful = "true"
			}

		} else {
			log.Printf("unknown action: %s", r.FormValue("action"))
		}
	}

	var sv_agent_name, sv_expires, sv_renewal_due, sv_serial, issuer string
	var x509_cert *x509.Certificate
	gw_age := 0

	sv_certificate := srv.Get_Service_Certificate(domain, config, false)

	if sv_certificate != nil {
		x509_cert, _ = x509.ParseCertificate(sv_certificate.Certificate[0])
		sv_agent_name = x509_cert.Subject.CommonName
		sv_expires = x509_cert.NotAfter.Format("2006-01-02 15:04:05 MST")
		sv_serial = x509_cert.SerialNumber.String()
		sv_renewal_due = strconv.Itoa(utils.Compute_Renewal_Timeline(x509_cert)) + " days"
		issuer = x509_cert.Issuer.Organization[0]
		gw_age = max(1, int(time.Since(x509_cert.NotBefore).Hours()*100/x509_cert.NotAfter.Sub(x509_cert.NotBefore).Hours()))
	} else {
		issuer = "Let's Encrypt"
		if config.Service.Authority == "letsencrypt-staging" {
			issuer = "(STAGING) " + issuer
		}
		sv_agent_name = domain
		sv_expires = "non issued"
		sv_serial = "not issued"
		sv_renewal_due = "( n/a )"
	}

	if strings.Contains(issuer, "Identity Plus") {
		issuer = "Identity Plus Self-Authority"
	}

	render_page(w, "perimeter", map[string]interface{}{
		"Cfg":              global.Config__,
		"CurrentPage":      "Perimeter",
		"SRV_Port":         global.Config__.AdminPort,
		"DynamicPages":     service_fonfigs,
		"Service":          config.Service,
		"Domain":           domain,
		"Title":            domain,
		"ServerSerial":     sv_serial,
		"ServerCN":         sv_agent_name,
		"ServerExpires":    sv_expires,
		"ServerRenewalDue": sv_renewal_due,
		"ServerAge":        gw_age,
		"Issuer":           issuer,
		"ToS":              utils.FetchLets_Encrypt_ToS(),
		"Test_Success":     test_successful,
		"PageError":        page_error,
	})
}

func (srv *Manager_Service) handle_tcp_config(w http.ResponseWriter, r *http.Request) {
	domain := r.Host
	if i := strings.Index(domain, ":"); i != -1 {
		domain = domain[:i]
	}
	page_error := ""
	service_fonfigs := srv.Get_Configurations()
	config := srv.Get_Service_Config(domain)

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, "Unable to parse form", http.StatusBadRequest)
			return
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "add-role" {
			config.Service.TCP.RolesAllowed = append(config.Service.TCP.RolesAllowed, r.FormValue("role"))
			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "remove-role" {
			roles := config.Service.TCP.RolesAllowed
			for i, role := range roles {
				if role == r.FormValue("role") {
					config.Service.TCP.RolesAllowed = append(roles[:i], roles[i+1:]...)
					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else {
			log.Printf("unknown action: %s", r.FormValue("action"))
		}
	}

	render_page(w, "my-service-tcp", map[string]interface{}{
		"Cfg":          global.Config__,
		"CurrentPage":  "TCP Config",
		"SRV_Port":     global.Config__.AdminPort,
		"DynamicPages": service_fonfigs,
		"Service":      config.Service,
		"Domain":       domain,
		"Title":        domain,
		"PageError":    page_error,
	})
}

func (srv *Manager_Service) handle_access_control(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()
	domain := r.Host
	if i := strings.Index(domain, ":"); i != -1 {
		domain = domain[:i]
	}
	config := srv.Get_Service_Config(domain)

	cert := r.TLS.PeerCertificates[0]
	var profile *selfauthority.Identity_Profile
	validation_error := ""
	if service := srv.Services.Get(domain); service == nil {
		validation_error = "no identity for " + domain
	} else if validated, err := service.Validate(r.Context(), cert); err != nil {
		validation_error = err.Error()
	} else {
		profile = validated
	}
	profile = shown(profile)

	if config.Service.HTTP.OIDC.Clients == nil {
		config.Service.HTTP.OIDC.Clients = []integrations.OIDC_Client{integrations.OIDC_Client{
			Id:     "client1",
			Secret: randomToken(16),
		}}
	}
	page_error := ""

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, "Unable to parse form", http.StatusBadRequest)
			return
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "edit-mtls" {
			config.Service.HTTP.AccessMode = r.FormValue("split")

			if r.FormValue("mtlsid") != "" {
				config.Service.HTTP.MtlsID = r.FormValue("mtlsid")
			}
			if r.FormValue("agent") != "" {
				config.Service.HTTP.MtlsAgent = r.FormValue("agent")
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "edit-trusted-proxy" {
			if r.FormValue("org-id") != "" {
				config.Service.HTTP.Trusted_Headers.MtlsOrgID = r.FormValue("org-id")
			}
			if r.FormValue("org-name") != "" {
				config.Service.HTTP.Trusted_Headers.MtlsOrgName = r.FormValue("org-name")
			}
			if r.FormValue("org-email") != "" {
				config.Service.HTTP.Trusted_Headers.MtlsOrgEmail = r.FormValue("org-email")
			}
			if r.FormValue("roles") != "" {
				config.Service.HTTP.Trusted_Headers.MtlsRoles = r.FormValue("roles")
			}
			if r.FormValue("local-id") != "" {
				config.Service.HTTP.Trusted_Headers.MtlsLocalID = r.FormValue("local-id")
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "edit-oidc" {

			for key := range r.Form {
				if strings.HasPrefix(key, "client-name-") {
					c := key[len("client-name-"):]
					for i, client := range config.Service.HTTP.OIDC.Clients {
						if escape_slash(client.Id) == c {
							new_name := r.FormValue(key)
							new_secret := r.FormValue("client-secret-" + c)

							if new_name == "" {
								config.Service.HTTP.OIDC.Clients = append(config.Service.HTTP.OIDC.Clients[:i], config.Service.HTTP.OIDC.Clients[i+1:]...)
								break
							}

							if new_secret == "" {
								new_secret = randomToken(16)
							}

							config.Service.HTTP.OIDC.Clients[i].Id = new_name
							config.Service.HTTP.OIDC.Clients[i].Secret = new_secret
						}
					}
				}
			}

			id := r.FormValue("new-client-name")
			secret := r.FormValue("new-client-secret")

			if id != "" {
				if secret == "" {
					secret = randomToken(16)
				}

				config.Service.HTTP.OIDC.Clients = append(config.Service.HTTP.OIDC.Clients, integrations.OIDC_Client{
					Id:     id,
					Secret: secret,
				})

			} else if id == "" && secret != "" {
				page_error = "Client ID must be specified."
			}

			// continue processeing
			if page_error == "" {
				page_error = srv.update_service_config(domain, config)
			}

		} else if r.FormValue("action") == "edit-mapped-roles" {

			for key := range r.Form {
				if strings.HasPrefix(key, "role-from-") {
					c := key[len("role-from-"):]
					for i, mapping := range config.Service.HTTP.Translator.Mappings {
						if escape_slash(mapping.Canonical) == c {
							new_canonical := r.FormValue(key)
							new_local := r.FormValue("role-to-" + c)

							if new_canonical == "" || new_local == "" {
								config.Service.HTTP.Translator.Mappings = append(config.Service.HTTP.Translator.Mappings[:i], config.Service.HTTP.Translator.Mappings[i+1:]...)
								break
							}

							config.Service.HTTP.Translator.Mappings[i].Canonical = new_canonical
							config.Service.HTTP.Translator.Mappings[i].Local = new_local
						}

					}
				}

			}

			canonical := r.FormValue("new-role-from")
			local := r.FormValue("new-role-to")

			if canonical != "" {
				if local == "" {
					local = canonical
				}

				config.Service.HTTP.Translator.Mappings = append(config.Service.HTTP.Translator.Mappings, integrations.Role_Mapping{
					Canonical: canonical,
					Local:     local,
				})

			} else if canonical == "" && local != "" {
				page_error = "Both canonical and local roles must be specified."
			}

			// continue processeing
			if page_error == "" {
				page_error = srv.update_service_config(domain, config)
			}

		} else {
			log.Printf("unknown action: %s", r.FormValue("action"))
		}
	}

	if validation_error != "" {
		page_error = "Unable to validate your certificate: " + validation_error
	}

	render_page(w, "my-service-access-ctl", map[string]interface{}{
		"Cfg":            global.Config__,
		"CurrentPage":    "Access Control",
		"SRV_Port":       global.Config__.AdminPort,
		"Local_Endpoint": global.Config__.LocalAuthenticatorEndpoint,
		"DynamicPages":   service_fonfigs,
		"Service":        config.Service,
		"Domain":         domain,
		"Title":          domain,
		"App_Port":       global.Config__.ApplicationPort,
		"PageError":      page_error,
		"OrgID":          org_reference(profile),
		"OrgName":        profile.Organizational_name,
		"OrgEmail":       profile.Organizational_email,
		"OrgRoles":       profile_roles(profile, config.Service.HTTP),
	})
}

func (srv *Manager_Service) handle_http_config(w http.ResponseWriter, r *http.Request) {
	service_fonfigs := srv.Get_Configurations()

	domain := r.Host
	if i := strings.Index(domain, ":"); i != -1 {
		domain = domain[:i]
	}
	config := srv.Get_Service_Config(domain)
	page_error := ""

	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			http.Error(w, "Unable to parse form", http.StatusBadRequest)
			return
		}

		handle_actions(r.FormValue("action"), r)

		if r.FormValue("action") == "edit-http" {
			config.Service.HTTP.Websockets = r.FormValue("ws") == "on"
			config.Service.HTTP.Wildcard = r.FormValue("wc") == "on"
			config.Service.HTTP.HostHeader = r.FormValue("host")

			if r.FormValue("xfw") != "" {
				config.Service.HTTP.XForwardedFor = r.FormValue("xfw")
			}
			if r.FormValue("xfwp") != "" {
				config.Service.HTTP.XForwardedProto = r.FormValue("xfwp")
			}
			if r.FormValue("xip") != "" {
				config.Service.HTTP.XRealIP = r.FormValue("xip")
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "change-path" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {
					if r.FormValue("new-path") != "" {
						config.Service.HTTP.Locations[i].Path = r.FormValue("new-path")
					}

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "change-custom" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {
					if r.FormValue("custom") != "" {
						config.Service.HTTP.Locations[i].CustomCommands = r.FormValue("custom")
					}

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "clone-location" {
			for _, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {

					new_location := location
					new_location.Path = location.Path + "clone/"

					config.Service.HTTP.Locations = append(config.Service.HTTP.Locations, new_location)

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "delete-location" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {

					config.Service.HTTP.Locations = append(config.Service.HTTP.Locations[:i], config.Service.HTTP.Locations[i+1:]...)

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "toggle-require" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {
					config.Service.HTTP.Locations[i].EnforceMTLS = r.FormValue("require") == "on"
					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "toggle-enforce" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {
					config.Service.HTTP.Locations[i].EnforceRoles = r.FormValue("enforce") == "on"
					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "toggle-all-roles" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {
					config.Service.HTTP.Locations[i].AllowAllRoles = r.FormValue("all-roles") == "on"
					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "add-location-role" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {

					if r.FormValue("new-role") != "" {
						config.Service.HTTP.Locations[i].RolesAllowed = append(config.Service.HTTP.Locations[i].RolesAllowed, r.FormValue("new-role"))
					}

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "add-location-ip-ex" {
			for i, location := range config.Service.HTTP.Locations {
				if location.Path == r.FormValue("path") {

					if r.FormValue("new-ip-ex") != "" {
						config.Service.HTTP.Locations[i].IPsAllowed = append(config.Service.HTTP.Locations[i].IPsAllowed, r.FormValue("new-ip-ex"))
					}

					break
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "remove-location-role" {
			if r.FormValue("role") != "" {
				for i, location := range config.Service.HTTP.Locations {
					if location.Path == r.FormValue("path") {
						for k, role := range config.Service.HTTP.Locations[i].RolesAllowed {
							if role == r.FormValue("role") {
								config.Service.HTTP.Locations[i].RolesAllowed = append(config.Service.HTTP.Locations[i].RolesAllowed[:k], config.Service.HTTP.Locations[i].RolesAllowed[k+1:]...)
								break
							}
						}

						break
					}
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else if r.FormValue("action") == "remove-location-ip-ex" {
			if r.FormValue("ip-ex") != "" {
				for i, location := range config.Service.HTTP.Locations {
					if location.Path == r.FormValue("path") {
						for k, role := range config.Service.HTTP.Locations[i].IPsAllowed {
							if role == r.FormValue("ip-ex") {
								config.Service.HTTP.Locations[i].IPsAllowed = append(config.Service.HTTP.Locations[i].IPsAllowed[:k], config.Service.HTTP.Locations[i].IPsAllowed[k+1:]...)
								break
							}
						}

						break
					}
				}
			}

			page_error = srv.update_service_config(domain, config)

		} else {
			log.Printf("unknown action: %s", r.FormValue("action"))
		}
	}

	render_page(w, "my-service-http", map[string]interface{}{
		"Cfg":            global.Config__,
		"CurrentPage":    "HTTP Config",
		"SRV_Port":       global.Config__.AdminPort,
		"Local_Endpoint": global.Config__.LocalAuthenticatorEndpoint,
		"DynamicPages":   service_fonfigs,
		"Service":        config.Service,
		"Domain":         domain,
		"Title":          domain,
		"App_Port":       global.Config__.ApplicationPort,
		"PageError":      page_error,
	})
}

func (srv *Manager_Service) update_service_config(domain string, config integrations.ServiceConfig) string {
	integrations.Write_Service_Config(global.Config__.DataDirectory+"/services/"+domain+".yaml", config)

	nginx_template := integrations.Nginx_Builder{
		Domain:          domain,
		MtlsIdDirectory: global.Config__.DataDirectory,
		Service:         config.Service,
	}

	lb_cfg := nginx_template.Build()

	// deploy test environment
	utils.WriteToFile(global.Config__.DataDirectory+"/services/work/nginx.conf", []byte(integrations.Build_Nginx("/services/work")))

	utils.DeleteConfFiles(global.Config__.DataDirectory + "/services/work/conf/stream/")
	utils.DeleteConfFiles(global.Config__.DataDirectory + "/services/work/conf/http/")

	destination_file := ""
	cleanup_file := ""

	if config.Service.Mode == "TCP" {
		os.MkdirAll(global.Config__.DataDirectory+"/conf/stream/", 0755)
		destination_file = "/conf/stream/" + domain + ".conf"
		cleanup_file = "/conf/http/" + domain + ".conf"
	} else {
		os.MkdirAll(global.Config__.DataDirectory+"/conf/http/", 0755)
		destination_file = "/conf/http/" + domain + ".conf"
		cleanup_file = "/conf/stream/" + domain + ".conf"
	}

	srv.mu.Lock()
	srv.managed_services[domain] = &config
	srv.mu.Unlock()
	utils.WriteToFile(global.Config__.DataDirectory+"/services/work"+destination_file, []byte(lb_cfg))
	test_result := nginx_template.Openresty_Test_Config(global.Config__.DataDirectory + "/services/work/nginx.conf")

	// in case no errors have been found
	// copy the modified configuration file into the production directory
	if test_result == "" {
		err := utils.MoveFile(global.Config__.DataDirectory+"/services/work"+destination_file, global.Config__.DataDirectory+destination_file)

		if _, err := os.Stat(global.Config__.DataDirectory + cleanup_file); err == nil {
			// Delete file to prevent overlapping port configuration in the http and stream section.
			err = os.Remove(global.Config__.DataDirectory + cleanup_file)
		}

		if err == nil {
			srv.Start_Openresty()
		} else {
			log.Printf("Error moving config file: %v\n", err)
		}
	}

	// log.Printf("test resuts: %s\n", test_result)

	return test_result
}

func (srv *Manager_Service) Start_Openresty() int {
	srv.openresty_mu.Lock()
	defer srv.openresty_mu.Unlock()

	if srv.openresty != nil {
		log.Printf("Openresty already running. Sending reload signal ...\n")
		if err := srv.openresty.Process.Signal(syscall.SIGHUP); err != nil {
			log.Printf("Error reloading %v ...\n", err)
		}

		return srv.openresty.SysProcAttr.Pgid
	}

	log.Printf("Starting Openresty HTTP/TCP Proxy Server with config: %s", global.Config__.DataDirectory+"/conf/nginx.conf")

	// configure_openresty();
	utils.WriteToFile(global.Config__.DataDirectory+"/conf/nginx.conf", []byte(integrations.Build_Nginx("")))

	// Command to start (replace with your own)
	srv.openresty = exec.Command("/usr/local/openresty/bin/openresty", "-g", "daemon off;", "-c", global.Config__.DataDirectory+"/conf/nginx.conf")
	srv.openresty.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}

	// Get the output pipe (stdout and stderr)
	stdout, err := srv.openresty.StdoutPipe()
	if err != nil {
		log.Printf("Error getting stdout: %v\n", err)
		return 0
	}
	stderr, err := srv.openresty.StderrPipe()
	if err != nil {
		log.Printf("Error getting stderr: %v\n", err)
		return 0
	}

	// Start the command
	err = srv.openresty.Start()
	if err != nil {
		log.Printf("Error starting command: %v\n", err)
		return 0
	}

	// Copy stdout and stderr to the console
	go io.Copy(utils.Log_Writer, stdout) // Redirect stdout to console
	go io.Copy(utils.Log_Writer, stderr) // Redirect stderr to console

	started := srv.openresty
	go func() {
		err := started.Wait()
		log.Println("Openresty exited:", err)

		srv.openresty_mu.Lock()
		if srv.openresty == started {
			srv.openresty = nil
		}
		srv.openresty_mu.Unlock()
	}()

	return srv.openresty.SysProcAttr.Pgid
}

func (srv *Manager_Service) Kill_Openresty() {
	srv.openresty_mu.Lock()
	defer srv.openresty_mu.Unlock()

	if srv.openresty != nil {
		syscall.Kill(-srv.openresty.SysProcAttr.Pgid, syscall.SIGTERM)
	}
}

func (srv *Manager_Service) Get_Service_Config(domain string) integrations.ServiceConfig {
	srv.mu.Lock()
	defer srv.mu.Unlock()

	config := srv.managed_services[domain]

	if config == nil {
		c := load_service_config(domain)
		config = &c
		srv.managed_services[domain] = config
	}

	return *config
}

func (srv *Manager_Service) Check_Port_Conflict(domain string, config integrations.ServiceConfig, mode string, port int) string {

	for dom, cfg := range srv.managed_services {
		if dom != domain {
			// if the mode of the service is TCP then any other service having the same port (TCP or HTTP)
			// will trigger a conflict
			if mode == "TCP" && cfg.Service.Port == port {
				return dom
			}

			// if the mode of the service is HTTP then we allow other HTTP services to have the same port
			// only TCP services with the same port will trigger a collision
			if (mode == "HTTP" || mode == "HTTPS") && cfg.Service.Mode == "TCP" && cfg.Service.Port == port {
				return dom
			}
		}
	}

	return ""
}

func load_service_config(domain string) integrations.ServiceConfig {
	if global.Config__.Verbose {
		log.Printf("loading configuration for %s", domain)
	}

	config, err := integrations.Parse_Service_Config(global.Config__.DataDirectory + "/services/" + domain + ".yaml")

	if err != nil {
		log.Printf("No config file for %s, initializing service", domain)
		config = integrations.ServiceConfig{
			Service: integrations.ManagedService{
				Port: global.Config__.ApplicationOperatingPort,
				Mode: "HTTP",
				Upstream: integrations.Upstream{
					Workers: []string{("localhost:1234")},
				},
				TCP: integrations.Tcp{
					RolesAllowed: []string{"org. administrator", "administrator"},
				},
				HTTP: integrations.Http{
					AccessMode:      "Gateway",
					Websockets:      false,
					HostHeader:      "",
					XForwardedFor:   "X-Forwarded-For",
					XForwardedProto: "X-Forwarded-Proto",
					XRealIP:         "X-Real-IP",
					MtlsID:          "X-mTLS-ID",
					MtlsAgent:       "X-mTLS-Agent",
					Trusted_Headers: integrations.Trusted_Headers_Auth{
						MtlsOrgID:    "X-mTLS-Org-ID",
						MtlsOrgName:  "X-mTLS-Org-Name",
						MtlsOrgEmail: "X-mTLS-Org-Email",
						MtlsRoles:    "X-mTLS-Roles",
						MtlsLocalID:  "X-mTLS-Local-ID",
					},
					Locations: []integrations.Location{
						integrations.Location{
							Path:           "/",
							EnforceMTLS:    true,
							EnforceRoles:   true,
							AllowAllRoles:  false,
							RolesAllowed:   []string{"org. administrator", "administrator"},
							CustomCommands: "# Nginx custom location scope commands",
						},
					},
				},
			},
		}

		integrations.Write_Service_Config(global.Config__.DataDirectory+"/services/"+domain+".yaml", config)
	}

	return config
}
