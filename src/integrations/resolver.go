/*
 * Copyright (c) 2024-2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus mTLS Gateway. Use of this source code is governed by the Clear BSD
 * License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package integrations

import (
	"bufio"
	"log"
	"net"
	"os"
	"strings"

	"identity.plus/mtls-gw/global"
)

// resolv_conf is where the system keeps its DNS servers.
const resolv_conf = "/etc/resolv.conf"

// fallback_resolver is systemd-resolved's local stub, used when no DNS server is known.
const fallback_resolver = "127.0.0.53"

// nginx_resolver returns the arguments of nginx's resolver directive: the DNS servers nginx
// uses to re-resolve upstream host names at runtime. They come from the gateway's configuration
// (resolvers), otherwise from /etc/resolv.conf, otherwise the fallback.
func nginx_resolver() string {
	var configured []string
	if global.Config__ != nil {
		configured = global.Config__.Resolvers
	}

	servers, source := resolver_servers(configured, resolv_conf)
	directive := format_resolvers(servers) + " ipv6=off"

	log.Printf("nginx resolver: %s (from %s)", directive, source)
	return directive
}

// resolver_servers picks the DNS servers, and says where they came from.
func resolver_servers(configured []string, resolv_path string) ([]string, string) {
	var servers []string
	for _, server := range configured {
		if server = strings.TrimSpace(server); server != "" {
			servers = append(servers, server)
		}
	}
	if len(servers) > 0 {
		return servers, "the configuration"
	}

	servers, err := read_resolv_conf(resolv_path)
	if err != nil {
		log.Printf("Unable to read %s: %v", resolv_path, err)
	}
	if len(servers) > 0 {
		return servers, resolv_path
	}

	log.Printf("No DNS server configured or found in %s, using %s", resolv_path, fallback_resolver)
	return []string{fallback_resolver}, "the fallback"
}

// read_resolv_conf returns the nameserver addresses in a resolv.conf file. Addresses with a zone
// (fe80::1%eth0) are skipped: nginx cannot use them.
func read_resolv_conf(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var servers []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue // also comments (# and ;) and other options
		}
		address := fields[1]
		if strings.Contains(address, "%") {
			continue
		}
		if net.ParseIP(address) == nil {
			continue
		}
		servers = append(servers, address)
	}
	return servers, scanner.Err()
}

// format_resolvers writes the servers as nginx expects them: IPv6 addresses in brackets.
func format_resolvers(servers []string) string {
	formatted := make([]string, len(servers))
	for i, server := range servers {
		if ip := net.ParseIP(server); ip != nil && ip.To4() == nil {
			formatted[i] = "[" + server + "]"
		} else {
			formatted[i] = server // IPv4, host[:port], or already bracketed
		}
	}
	return strings.Join(formatted, " ")
}
