//go:build windows

package main

import (
	"encoding/csv"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

func GetConfiguredDNSServers() []string {
	out, err := exec.Command("ipconfig", "/all").Output()
	if err != nil {
		return nil
	}
	return parseIPConfigDNS(string(out))
}

func parseIPConfigDNS(output string) []string {
	seen := make(map[string]bool)
	var servers []string
	inDNSBlock := false

	addIfIP := func(raw string) {
		clean := strings.TrimSpace(raw)
		if idx := strings.Index(clean, "%"); idx != -1 {
			clean = clean[:idx]
		}
		if addr, err := netip.ParseAddr(clean); err == nil {
			ipStr := addr.String()
			if !seen[ipStr] {
				seen[ipStr] = true
				servers = append(servers, ipStr)
			}
		}
	}

	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			inDNSBlock = false
			continue
		}
		if strings.Contains(line, "DNS Servers") && strings.Contains(line, ":") {
			inDNSBlock = true
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				addIfIP(parts[1])
			}
			continue
		}
		if inDNSBlock {
			if strings.Contains(line, " : ") || strings.Contains(trimmed, ":") && !strings.Contains(trimmed, "::") && strings.Count(trimmed, ":") == 1 {
				inDNSBlock = false
				continue
			}
			// Check if continuation line is an IP address
			clean := trimmed
			if idx := strings.Index(clean, "%"); idx != -1 {
				clean = clean[:idx]
			}
			if _, err := netip.ParseAddr(clean); err == nil {
				addIfIP(clean)
			} else {
				inDNSBlock = false
			}
		}
	}
	return servers
}

func DetectLocalAgents() []LocalAgent {
	out, err := exec.Command("tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	rows, err := r.ReadAll()
	if err != nil {
		return nil
	}
	var names []string
	for _, row := range rows {
		if len(row) > 0 {
			names = append(names, row[0])
		}
	}
	return matchKnownAgents(names)
}

// ShouldPauseOnExit returns true when launched in its own console (Explorer double-click).
func ShouldPauseOnExit() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetConsoleProcessList")
	if err := proc.Find(); err != nil {
		return false
	}
	var pids [4]uint32
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return ret == 1
}
