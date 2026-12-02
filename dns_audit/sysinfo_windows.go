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

// GetLocalFirewallInfo reads Windows Firewall profile status and active outbound
// Block rules directly from HKLM registry (zero child processes, non-admin read-only).
func GetLocalFirewallInfo() LocalFirewallInfo {
	info := LocalFirewallInfo{Available: true}
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	procQuery := advapi32.NewProc("RegQueryValueExW")
	procEnum := advapi32.NewProc("RegEnumValueW")

	readDWORD := func(hKey syscall.Handle, name string) (uint32, bool) {
		namePtr, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			return 0, false
		}
		var valType uint32
		var val uint32
		var bufLen uint32 = 4
		ret, _, _ := procQuery.Call(
			uintptr(hKey),
			uintptr(unsafe.Pointer(namePtr)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&val)),
			uintptr(unsafe.Pointer(&bufLen)),
		)
		if ret != 0 || valType != syscall.REG_DWORD {
			return 0, false
		}
		return val, true
	}

	profileSpecs := []struct {
		display string
		subkey  string
	}{
		{"Domain", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`},
		{"Private", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`},
		{"Public", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`},
	}

	for _, ps := range profileSpecs {
		subPtr, err := syscall.UTF16PtrFromString(ps.subkey)
		if err != nil {
			continue
		}
		var hKey syscall.Handle
		if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, subPtr, 0, syscall.KEY_READ, &hKey); err != nil {
			continue
		}
		enabledVal, okEn := readDWORD(hKey, "EnableFirewall")
		outVal, okOut := readDWORD(hKey, "DefaultOutboundAction")
		_ = syscall.RegCloseKey(hKey)

		defAction := "Allow"
		if okOut && outVal == 1 {
			defAction = "Block"
		}
		info.Profiles = append(info.Profiles, FirewallProfileInfo{
			Name:                  ps.display,
			Enabled:               !okEn || enabledVal != 0,
			DefaultOutboundAction: defAction,
		})
	}

	rulesPath, err := syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`)
	if err == nil {
		var hKey syscall.Handle
		if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, rulesPath, 0, syscall.KEY_READ, &hKey); err == nil {
			defer syscall.RegCloseKey(hKey)
			nameBuf := make([]uint16, 512)
			dataBuf := make([]uint16, 4096)
			for idx := uint32(0); ; idx++ {
				nameLen := uint32(len(nameBuf))
				dataLen := uint32(len(dataBuf) * 2)
				var valType uint32
				ret, _, _ := procEnum.Call(
					uintptr(hKey),
					uintptr(idx),
					uintptr(unsafe.Pointer(&nameBuf[0])),
					uintptr(unsafe.Pointer(&nameLen)),
					0,
					uintptr(unsafe.Pointer(&valType)),
					uintptr(unsafe.Pointer(&dataBuf[0])),
					uintptr(unsafe.Pointer(&dataLen)),
				)
				if ret == 234 { // ERROR_MORE_DATA
					if int(dataLen/2)+1 > len(dataBuf) {
						dataBuf = make([]uint16, int(dataLen/2)+1)
					}
					if int(nameLen)+1 > len(nameBuf) {
						nameBuf = make([]uint16, int(nameLen)+1)
					}
					nameLen = uint32(len(nameBuf))
					dataLen = uint32(len(dataBuf) * 2)
					ret, _, _ = procEnum.Call(
						uintptr(hKey),
						uintptr(idx),
						uintptr(unsafe.Pointer(&nameBuf[0])),
						uintptr(unsafe.Pointer(&nameLen)),
						0,
						uintptr(unsafe.Pointer(&valType)),
						uintptr(unsafe.Pointer(&dataBuf[0])),
						uintptr(unsafe.Pointer(&dataLen)),
					)
				}
				if ret == 259 { // ERROR_NO_MORE_ITEMS
					break
				}
				if ret != 0 {
					break
				}
				if valType == syscall.REG_SZ || valType == syscall.REG_EXPAND_SZ {
					ruleID := syscall.UTF16ToString(nameBuf[:nameLen])
					rawRule := syscall.UTF16ToString(dataBuf[:dataLen/2])
					if parsed, ok := parseWindowsFirewallRule(ruleID, rawRule); ok {
						info.BlockRules = append(info.BlockRules, parsed)
					}
				}
			}
		} else {
			info.Error = err.Error()
		}
	}
	return info
}
