package connwatch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ParseListenerAddr parses a listen address string (e.g. "127.0.0.1:8080" or ":8080")
// into a netip.AddrPort.
func ParseListenerAddr(addrStr string) (netip.AddrPort, bool) {
	if addrStr == "" {
		return netip.AddrPort{}, false
	}
	if strings.HasPrefix(addrStr, ":") {
		addrStr = "127.0.0.1" + addrStr
	}
	if ap, err := netip.ParseAddrPort(addrStr); err == nil {
		return ap, true
	}
	host, portStr, err := net.SplitHostPort(addrStr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

// BuildIgnore constructs Ignore rules from listener addresses, proxy host, and self PIDs.
// Returns any non-fatal warnings (e.g. DNS lookup failure for proxyHost).
func BuildIgnore(ctx context.Context, httpListen, socksListen, proxyHost string, selfPIDs ...int) (Ignore, []string) {
	var ig Ignore
	var warnings []string

	seenPID := make(map[int]struct{}, len(selfPIDs))
	for _, pid := range selfPIDs {
		if pid <= 0 {
			continue
		}
		if _, dup := seenPID[pid]; dup {
			continue
		}
		seenPID[pid] = struct{}{}
		ig.SelfPIDs = append(ig.SelfPIDs, pid)
	}

	if ap, ok := ParseListenerAddr(httpListen); ok {
		ig.Listeners = append(ig.Listeners, ap)
	}
	if ap, ok := ParseListenerAddr(socksListen); ok {
		ig.Listeners = append(ig.Listeners, ap)
	}

	if proxyHost != "" {
		if ip, err := netip.ParseAddr(proxyHost); err == nil {
			ig.ProxyIPs = append(ig.ProxyIPs, ip.Unmap())
		} else {
			resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ips, err := net.DefaultResolver.LookupIP(resolveCtx, "ip", proxyHost)
			cancel()
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("не удалось резолвить адрес прокси %q (%v) — соединения самого gostpx могут попасть в отчёт", proxyHost, err))
			} else {
				for _, ip := range ips {
					if nip, ok := netip.AddrFromSlice(ip); ok {
						ig.ProxyIPs = append(ig.ProxyIPs, nip.Unmap())
					}
				}
			}
		}
	}

	return ig, warnings
}

// FormatCLI formats a Report for terminal output (`gostpx doctor --connections`).
func FormatCLI(report Report) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Соединения мимо прокси на %s (эвристика: соединение мимо слушателей gostpx и не в локальную сеть):\n", report.Taken.Format("15:04:05")))

	for _, w := range report.Warnings {
		sb.WriteString(fmt.Sprintf("⚠ %s\n", w))
	}

	if len(report.Bypass) == 0 {
		sb.WriteString("мимо прокси соединений не видно\n")
	} else {
		for _, g := range report.Bypass {
			sb.WriteString(formatProcessLine(g, ""))
			sb.WriteByte('\n')
		}
	}

	if report.Skipped > 0 {
		sb.WriteString(fmt.Sprintf("⚠ %d %s недоступно для проверки (повышенные права)\n", report.Skipped, ConnectionsWord(report.Skipped)))
	}

	return strings.TrimRight(sb.String(), "\n")
}

// FormatTray formats a Report for the tray info dialog (capped at 9 process lines).
func FormatTray(report Report) string {
	var sb strings.Builder
	if len(report.Bypass) == 0 {
		sb.WriteString("Мимо прокси соединений не видно.\n(эвристика: соединение мимо слушателей gostpx и не в локальную сеть)")
	} else {
		sb.WriteString(fmt.Sprintf("Соединения мимо прокси на %s (эвристика):\n", report.Taken.Format("15:04:05")))
		maxLines := 9
		displayed := 0
		for i, g := range report.Bypass {
			if displayed >= maxLines-1 && len(report.Bypass)-i > 1 {
				sb.WriteString(fmt.Sprintf("... и ещё %d процессов\n", len(report.Bypass)-i))
				break
			}
			sb.WriteString(formatProcessLine(g, "• "))
			sb.WriteByte('\n')
			displayed++
		}
	}

	if report.Skipped > 0 {
		sb.WriteString(fmt.Sprintf("\n⚠ %d %s недоступно для проверки (повышенные права)", report.Skipped, ConnectionsWord(report.Skipped)))
	}
	for _, w := range report.Warnings {
		sb.WriteString(fmt.Sprintf("\n⚠ %s", w))
	}

	return strings.TrimSpace(sb.String())
}

func formatProcessLine(g ProcessGroup, prefix string) string {
	pidStrs := make([]string, len(g.PIDs))
	for i, pid := range g.PIDs {
		pidStrs[i] = strconv.Itoa(pid)
	}
	pidStr := strings.Join(pidStrs, ", ")

	sampleStrs := make([]string, len(g.Samples))
	for i, s := range g.Samples {
		sampleStrs[i] = s.String()
	}

	if len(sampleStrs) > 0 {
		return fmt.Sprintf("%s%s (PID %s): %d %s, напр. %s", prefix, g.Process, pidStr, g.Count, ConnectionsWord(g.Count), strings.Join(sampleStrs, ", "))
	}
	return fmt.Sprintf("%s%s (PID %s): %d %s", prefix, g.Process, pidStr, g.Count, ConnectionsWord(g.Count))
}
