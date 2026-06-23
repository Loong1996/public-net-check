package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// hop 表示路由跟踪中的一跳。IP 为空表示该跳超时未响应。
type hop struct {
	TTL  int    `json:"ttl"`
	IP   string `json:"ip"`
	Kind string `json:"kind"` // private | cgnat | public | timeout
}

// routeInfo 汇总到公网前的路径结构，用于判断上级 NAT 是否由你自己可控。
type routeInfo struct {
	Gateway      string `json:"gateway"`       // 默认网关（通常是你的路由器）
	Hops         []hop  `json:"hops"`          // 逐跳列表
	HopsToPublic int    `json:"hops_to_public"` // 第几跳到达公网；0=未知/未到达
	PrivateHops  int    `json:"private_hops"`  // 到公网前的私网/运营商跳数（NAT 层数近似）
	HasCGNAT     bool   `json:"has_cgnat"`     // 链路是否经过运营商级 NAT(100.64/10)
	Controllable string `json:"controllable"`  // yes | no | maybe | n/a | unknown
	Note         string `json:"note"`
}

// 运营商级 NAT 段，单独判定以便给出针对性提示。
var cgnatNet = func() *net.IPNet { _, n, _ := net.ParseCIDR("100.64.0.0/10"); return n }()

func isCGNAT(ip net.IP) bool { return ip != nil && cgnatNet.Contains(ip) }

func hopKind(ip net.IP) string {
	switch {
	case ip == nil:
		return "timeout"
	case isCGNAT(ip):
		return "cgnat"
	case isPrivateIP(ip):
		return "private"
	default:
		return "public"
	}
}

var ipv4Re = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

// traceRoute 跟踪到公网目标的路径并分析 NAT 结构。
// 借助系统的 traceroute/tracert（无需 root），失败时返回提示。
func traceRoute(ctx context.Context) (*routeInfo, []string) {
	target := "1.1.1.1"
	if t := os.Getenv("PNC_TRACE_TARGET"); t != "" {
		target = t // 允许自定义跟踪目标（调试 / 特殊网络）
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	name, args := tracerouteCmd(target)
	out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
	if (err != nil || len(out) == 0) && runtime.GOOS == "linux" {
		// 部分 Linux 未装 traceroute，回退 tracepath。
		if o2, e2 := exec.CommandContext(cctx, "tracepath", "-n", target).CombinedOutput(); len(o2) > 0 {
			out, err = o2, e2
		}
	}
	if len(out) == 0 {
		msg := "路由跟踪不可用"
		if err != nil {
			msg += "（" + err.Error() + "）"
		}
		return nil, []string{msg + "：请确认系统已安装 traceroute/tracert"}
	}

	hops := parseHops(string(out))
	if len(hops) == 0 {
		return nil, []string{"未能解析路由跟踪结果"}
	}
	return analyzeRoute(hops), nil
}

func tracerouteCmd(target string) (string, []string) {
	switch runtime.GOOS {
	case "windows":
		// -d 不反查域名，-h 最大跳数，-w 每跳超时(ms)
		return "tracert", []string{"-d", "-h", "12", "-w", "800", target}
	default: // darwin / linux / *bsd
		// -n 数字化，-w 每跳等待秒，-q 每跳探测数，-m 最大跳数
		return "traceroute", []string{"-n", "-w", "1", "-q", "1", "-m", "12", target}
	}
}

// parseHops 从 traceroute/tracert 文本输出解析逐跳 IP。
func parseHops(out string) []hop {
	var hops []hop
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ttl, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
		if err != nil {
			continue // 跳过表头/结尾等非跳行
		}
		ip := ""
		for _, tok := range fields[1:] {
			m := ipv4Re.FindString(tok)
			if m == "" {
				continue
			}
			if p := net.ParseIP(m); p != nil && p.To4() != nil {
				ip = m
				break
			}
		}
		hops = append(hops, hop{TTL: ttl, IP: ip, Kind: hopKind(net.ParseIP(ip))})
	}
	return hops
}

// analyzeRoute 依据逐跳类型推断 NAT 层数与「路由器是否可控」。
func analyzeRoute(hops []hop) *routeInfo {
	ri := &routeInfo{Hops: hops}

	for _, h := range hops {
		if h.Kind == "public" {
			ri.HopsToPublic = h.TTL
			break
		}
		if h.Kind == "cgnat" {
			ri.HasCGNAT = true
		}
		if h.Kind == "private" || h.Kind == "cgnat" {
			ri.PrivateHops++
		}
	}
	if len(hops) > 0 && (hops[0].Kind == "private" || hops[0].Kind == "cgnat") {
		ri.Gateway = hops[0].IP
	}

	allTimeout := true
	for _, h := range hops {
		if h.IP != "" {
			allTimeout = false
			break
		}
	}

	switch {
	case allTimeout:
		ri.Controllable = "unknown"
		ri.Note = "路由跟踪全程无响应（可能被网络屏蔽 ICMP/UDP），无法判断 NAT 结构。"
	case ri.HopsToPublic == 1:
		ri.Controllable = "n/a"
		ri.Note = "第一跳即公网，本机基本直连公网，无需在路由器做端口转发。"
	case ri.HasCGNAT:
		ri.Controllable = "no"
		ri.Note = "链路经过运营商级 NAT(100.64.0.0/10)。仅设置自己的路由器无法让外网直连——" +
			"需向运营商申请公网 IP，或改用内网穿透/FRP/frps 等方案。"
	case ri.PrivateHops == 1 && ri.HopsToPublic >= 2:
		ri.Controllable = "yes"
		ri.Note = fmt.Sprintf("单层 NAT：你的路由器（网关 %s）直接对接公网。"+
			"在路由器上为目标端口设置「端口转发/端口映射」即可让外网访问。", ri.Gateway)
	case ri.PrivateHops >= 2:
		ri.Controllable = "maybe"
		ri.Note = "疑似多层 NAT（如光猫 + 路由器双重 NAT）。需在每一层都设置端口转发，" +
			"或把光猫改为桥接、由你的路由器直接拨号，才能由你单独控制。"
	default:
		ri.Controllable = "unknown"
		ri.Note = "未能确定到达公网前的 NAT 结构。"
	}
	return ri
}

// printRoute 以终端形式输出路由分析。
func printRoute(ri *routeInfo) {
	const (
		green  = "\033[32m"
		red    = "\033[31m"
		yellow = "\033[33m"
		cyan   = "\033[36m"
		bold   = "\033[1m"
		reset  = "\033[0m"
	)
	fmt.Println(bold + "\n═══ 上级网络 / 路由分析 ═══" + reset)
	for _, h := range ri.Hops {
		ip := h.IP
		color := ""
		tag := ""
		switch h.Kind {
		case "public":
			color, tag = green, "公网"
		case "cgnat":
			color, tag = red, "运营商NAT"
		case "private":
			color, tag = yellow, "内网"
		default:
			ip, color, tag = "*", "", "超时"
		}
		fmt.Printf("  %2d  %s%-15s%s  %s\n", h.TTL, color, ip, reset, tag)
	}
	if ri.HopsToPublic > 0 {
		fmt.Printf("\n经 %s%d%s 跳到达公网；到公网前私网/运营商跳数：%d\n",
			bold, ri.HopsToPublic, reset, ri.PrivateHops)
	}
	mark := map[string]string{
		"yes":     green + "✓ 路由器可控" + reset,
		"no":      red + "✗ 路由器不可控（运营商 NAT）" + reset,
		"maybe":   yellow + "! 多层 NAT，需逐层设置" + reset,
		"n/a":     green + "✓ 已直连公网" + reset,
		"unknown": yellow + "? 无法判断" + reset,
	}[ri.Controllable]
	fmt.Printf("%s\n%s%s\n", mark, cyan, ri.Note)
	fmt.Print(reset)
}
