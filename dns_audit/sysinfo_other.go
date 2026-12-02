//go:build !windows

package main

import (
	"net/netip"
	"os"
	"strings"
)

func GetConfiguredDNSServers() []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if addr, err := netip.ParseAddr(fields[1]); err == nil {
				s := addr.String()
				if !seen[s] {
					seen[s] = true
					servers = append(servers, s)
				}
			}
		}
	}
	return servers
}

func DetectLocalAgents() []LocalAgent {
	return nil
}

func ShouldPauseOnExit() bool {
	return false
}

func GetLocalFirewallInfo() LocalFirewallInfo {
	return LocalFirewallInfo{Available: false}
}
