package main

import (
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// 隧道类网卡名前缀（VPN / 代理 TUN / WireGuard 等）。
var tunnelIfaceRe = regexp.MustCompile(`(?i)^(utun|tun|tap|ppp|wg|wintun|nordlynx|proton|tailscale|ipsec|gpd|zt|clash)`)

// defaultRouteIface 返回默认路由所用的网卡名（取不到则返回空）。
func defaultRouteIface() string {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("route", "-n", "get", "default").Output()
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "interface:") {
				return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
			}
		}
	case "linux":
		out, err := exec.Command("ip", "route", "show", "default").Output()
		if err != nil {
			return ""
		}
		f := strings.Fields(string(out))
		for i, t := range f {
			if t == "dev" && i+1 < len(f) {
				return f[i+1]
			}
		}
	}
	return ""
}

// detectProxyTUN 依据出口地址段与默认路由网卡，判断是否处于 VPN/代理 TUN 环境。
// 返回非空字符串表示疑似处于此类环境，内容为判断依据。
func detectProxyTUN(outbound string) string {
	var reasons []string

	if ip := net.ParseIP(outbound); ip != nil {
		if _, n, err := net.ParseCIDR("198.18.0.0/15"); err == nil && n.Contains(ip) {
			reasons = append(reasons, "出口地址 "+outbound+" 属 198.18.0.0/15（Clash/TUN 典型 fake-ip 段）")
		}
	}
	if ifc := defaultRouteIface(); ifc != "" && tunnelIfaceRe.MatchString(ifc) {
		reasons = append(reasons, "默认路由经隧道网卡 "+ifc)
	}
	return strings.Join(reasons, "；")
}
