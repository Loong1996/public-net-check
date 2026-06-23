// Command public-net-check 检测当前网络环境：
//  1. 本机是否直接持有公网 IP（还是处于 NAT 之后）
//  2. 在某个端口起监听后，外网能否直接访问到该端口
//
// 端口可达性通过 check-host.net 的公开 API 完成——它会从全球多个
// 节点主动回连你的「公网IP:端口」，从而提供真正的「外部视角」。
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const checkHostBase = "https://check-host.net"

// version 在构建时通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

// 查询出口公网 IP 的服务列表，按顺序尝试，返回第一个成功的结果。
var publicIPServices = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://ipinfo.io/ip",
	"https://api.ip.sb/ip",
}

type result struct {
	OutboundLocalIP string   `json:"outbound_local_ip"`
	LocalIPs        []string `json:"local_ips"`
	PublicIP        string   `json:"public_ip"`
	DirectPublic    bool     `json:"direct_public_ip"`
	BehindNAT       bool     `json:"behind_nat"`
	ProxyEnv        string   `json:"proxy_env,omitempty"` // 非空表示疑似 VPN/代理 TUN 环境
	Region          string   `json:"region"`
	Port            int      `json:"port"`
	PortChecked     bool     `json:"port_checked"`
	PortReachable   bool     `json:"port_reachable"`
	ReachableNodes  []string `json:"reachable_nodes,omitempty"`
	BlockedNodes    []string `json:"blocked_nodes,omitempty"`
	CNCheckURL      string     `json:"cn_check_url,omitempty"` // 中国大陆一键检测链接
	Verdict         string     `json:"verdict,omitempty"`
	Route           *routeInfo `json:"route,omitempty"`
	UPnP            *upnpInfo  `json:"upnp,omitempty"`
	Notes           []string   `json:"notes,omitempty"`
}

// detectOptions 汇总一次检测所需的参数。
type detectOptions struct {
	Port         int
	Existing     bool
	Nodes        []string
	Region       string
	NoPortCheck  bool
	NoRoute      bool
	NoUPnP       bool
	Timeout      time.Duration
	Hold         time.Duration
	KeepListener bool // web 模式：探测后保持监听到进程退出，供大陆 itdog 链接核验
}

// regionNodes 把地区预设映射到 check-host.net 的固定节点。
// nil 表示让 check-host 随机挑选全球节点。
var regionNodes = map[string][]string{
	"hk":     {"hk1.node.check-host.net"},
	"asia":   {"hk1.node.check-host.net", "jp1.node.check-host.net", "sg1.node.check-host.net", "in1.node.check-host.net"},
	"global": nil,
}

func main() {
	port := flag.Int("port", 0, "要检测的端口号；0 表示自动挑选一个随机空闲端口")
	noPortCheck := flag.Bool("no-port-check", false, "只判断公网/NAT，跳过端口可达性检测")
	existing := flag.Bool("existing", false, "不自己起监听，直接检测该端口上已有的服务")
	noRoute := flag.Bool("no-route", false, "跳过路由跟踪 / 上级 NAT 分析")
	noUPnP := flag.Bool("no-upnp", false, "跳过 UPnP / 路由器自动映射检测")
	region := flag.String("region", "asia", "检测节点地区：asia(港/日/新/印) | hk(仅香港) | global(全球随机)")
	nodes := flag.String("nodes", "", "自定义 check-host 节点，逗号分隔，覆盖 --region")
	hold := flag.Duration("hold", 0, "探测后保持端口监听一段时间(如 60s)，便于用 itdog 链接从大陆手动核验")
	web := flag.Bool("web", false, "以本地网页展示结果（双击运行的默认方式）")
	cli := flag.Bool("cli", false, "在终端输出结果（适合服务器/脚本）")
	jsonOut := flag.Bool("json", false, "以 JSON 格式输出结果（隐含 --cli）")
	pause := flag.Bool("pause", false, "终端输出后等待回车再退出（防止双击运行的窗口闪退）")
	timeout := flag.Duration("timeout", 30*time.Second, "端口检测整体超时时间")
	showVer := flag.Bool("version", false, "显示版本并退出")
	flag.Parse()

	if *showVer {
		fmt.Println("public-net-check", version)
		return
	}

	// 解析检测节点：--nodes 优先，否则按 --region 预设。
	var checkNodes []string
	if *nodes != "" {
		for _, n := range strings.Split(*nodes, ",") {
			if n = strings.TrimSpace(n); n != "" {
				checkNodes = append(checkNodes, n)
			}
		}
	} else if rn, ok := regionNodes[*region]; ok {
		checkNodes = rn
	} else {
		fmt.Fprintf(os.Stderr, "未知地区 %q，可选：asia | hk | global\n", *region)
		os.Exit(2)
	}

	opts := detectOptions{
		Port:        *port,
		Existing:    *existing,
		Nodes:       checkNodes,
		Region:      *region,
		NoPortCheck: *noPortCheck,
		NoRoute:     *noRoute,
		NoUPnP:      *noUPnP,
		Timeout:     *timeout,
		Hold:        *hold,
	}

	// 模式判定：默认网页；--cli/--json 走终端。
	if *web || (!*cli && !*jsonOut) {
		if err := runWeb(opts); err != nil {
			fmt.Fprintln(os.Stderr, "启动网页失败:", err)
			os.Exit(1)
		}
		return
	}

	res := detect(context.Background(), opts)
	if res.PublicIP == "" {
		printNotes(res)
		maybePause(*pause)
		os.Exit(1)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
	} else {
		printHuman(res, *noPortCheck)
	}
	maybePause(*pause)
}

// detect 执行一次完整检测，返回结果（任何子步骤失败只记入 Notes，不中断）。
func detect(ctx context.Context, o detectOptions) *result {
	res := &result{Region: o.Region}

	// 1) 本机网卡 IP
	res.LocalIPs = localIPv4s()
	res.OutboundLocalIP = outboundIP()
	res.ProxyEnv = detectProxyTUN(res.OutboundLocalIP)

	// 2) 出口公网 IP
	pub, err := publicIP(ctx)
	if err != nil {
		res.Notes = append(res.Notes, "无法获取公网 IP: "+err.Error())
		return res
	}
	res.PublicIP = pub

	// 3) 判断直连公网 / NAT
	out := net.ParseIP(res.OutboundLocalIP)
	switch {
	case res.OutboundLocalIP == "":
		res.Notes = append(res.Notes, "无法确定出口本地 IP，公网判断可能不准确")
	case isPrivateIP(out):
		res.BehindNAT = true
	case res.OutboundLocalIP == res.PublicIP:
		res.DirectPublic = true
	default:
		// 出口本地 IP 是公网地址但与对外可见的公网 IP 不一致，
		// 多见于一对一 NAT / 弹性公网 IP 等场景。
		res.BehindNAT = true
		res.Notes = append(res.Notes, "出口本地 IP 为公网地址但与对外公网 IP 不同，疑似 1:1 NAT / 弹性公网 IP")
	}

	// 4) 路由跟踪与端口检测并行执行，缩短总耗时。
	//    路由分析只写 res.Route（独立字段），端口检测只在本 goroutine 写 res，互不冲突。
	var wg sync.WaitGroup
	var routeNotes, upnpNotes []string
	if !o.NoRoute {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.Route, routeNotes = traceRoute(ctx)
		}()
	}
	if !o.NoUPnP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.UPnP, upnpNotes = detectUPnP(ctx, res.PublicIP)
		}()
	}
	if !o.NoPortCheck {
		if err := runPortCheck(ctx, res, o); err != nil {
			res.Notes = append(res.Notes, "端口检测失败: "+err.Error())
		}
	}
	wg.Wait()
	res.Notes = append(res.Notes, routeNotes...)
	res.Notes = append(res.Notes, upnpNotes...)
	return res
}

// keptListeners 保存网页模式下需要持续存活的监听器（直到进程退出），
// 以便用户从浏览器点击 itdog 链接时端口仍处于监听状态。
var keptListeners []net.Listener

// runPortCheck 在本地起一个临时监听（除非 Existing），
// 然后请 check-host.net 从多个外部节点回连，判断端口是否外网可达。
func runPortCheck(ctx context.Context, res *result, o detectOptions) error {
	if res.PublicIP == "" {
		return fmt.Errorf("缺少公网 IP，无法检测")
	}

	port := o.Port
	var ln net.Listener
	if !o.Existing {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return fmt.Errorf("无法在端口 %d 监听: %w", port, err)
		}
		ln = l
		port = ln.Addr().(*net.TCPAddr).Port
		// 持续 accept 并立即关闭连接，确保外部探针能完成 TCP 握手。
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	if port == 0 {
		if ln != nil {
			ln.Close()
		}
		return fmt.Errorf("使用 --existing 时必须用 --port 指定端口")
	}
	res.Port = port
	res.PortChecked = true
	// 海外探测服务无中国大陆节点，给出 itdog 一键链接（含大陆多节点）供浏览器核验。
	res.CNCheckURL = fmt.Sprintf("https://www.itdog.cn/tcping/%s/%d", res.PublicIP, port)

	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	reachable, blocked, err := checkHostTCP(cctx, res.PublicIP, port, o.Nodes)
	if err != nil {
		if ln != nil && !o.KeepListener {
			ln.Close()
		}
		return err
	}
	res.ReachableNodes = reachable
	res.BlockedNodes = blocked
	res.PortReachable = len(reachable) > 0
	res.Verdict = verdict(res)

	// 监听生命周期管理
	switch {
	case ln == nil:
		// --existing：未自建监听，无需处理
	case o.KeepListener:
		// 网页模式：保持监听到进程退出，供大陆 itdog 链接核验
		keptListeners = append(keptListeners, ln)
	case o.Hold > 0:
		fmt.Printf("\n\033[36m端口 %d 监听保持中（%s）。请现在用浏览器打开以从中国大陆核验:\n  %s\033[0m\n",
			port, o.Hold, res.CNCheckURL)
		select {
		case <-time.After(o.Hold):
		case <-ctx.Done():
		}
		ln.Close()
	default:
		ln.Close()
	}
	return nil
}

// ---- check-host.net API ----

type chkInit struct {
	OK        int                 `json:"ok"`
	RequestID string              `json:"request_id"`
	Nodes     map[string][]string `json:"nodes"`
	Error     string              `json:"error"`
}

type chkItem struct {
	Address string  `json:"address"`
	Time    float64 `json:"time"`
	Error   string  `json:"error"`
}

// checkHostTCP 发起一次 TCP 连通性检测，轮询结果，
// 返回成功回连的节点描述列表与被阻断的节点描述列表。
func checkHostTCP(ctx context.Context, ip string, port int, nodes []string) (reachable, blocked []string, err error) {
	host := fmt.Sprintf("%s:%d", ip, port)
	u := fmt.Sprintf("%s/check-tcp?host=%s", checkHostBase, host)
	if len(nodes) > 0 {
		for _, n := range nodes {
			u += "&node=" + n
		}
	} else {
		u += "&max_nodes=4"
	}

	var init chkInit
	if err := getJSON(ctx, u, &init); err != nil {
		return nil, nil, err
	}
	if init.OK != 1 || init.RequestID == "" {
		if init.Error != "" {
			return nil, nil, fmt.Errorf("check-host 拒绝请求: %s", init.Error)
		}
		return nil, nil, fmt.Errorf("check-host 返回异常")
	}

	// 节点名 -> 友好描述（国家/城市）
	label := func(node string) string {
		if meta, ok := init.Nodes[node]; ok && len(meta) >= 3 {
			return fmt.Sprintf("%s/%s (%s)", meta[1], meta[2], node)
		}
		return node
	}

	resultURL := fmt.Sprintf("%s/check-result/%s", checkHostBase, init.RequestID)
	total := len(init.Nodes)
	done := map[string]bool{}

	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		var raw map[string]json.RawMessage
		if err := getJSON(ctx, resultURL, &raw); err == nil {
			for node, msg := range raw {
				if done[node] || string(msg) == "null" {
					continue // 该节点尚未返回
				}
				var items []*chkItem
				if json.Unmarshal(msg, &items) != nil {
					continue
				}
				done[node] = true
				if len(items) > 0 && items[0] != nil && items[0].Error == "" {
					reachable = append(reachable, label(node))
				} else {
					reason := "超时/无响应"
					if len(items) > 0 && items[0] != nil && items[0].Error != "" {
						reason = items[0].Error
					}
					blocked = append(blocked, fmt.Sprintf("%s: %s", label(node), reason))
				}
			}
		}
		if len(done) >= total && total > 0 {
			break
		}
		select {
		case <-ctx.Done():
			// 超时：把未返回的节点标记为不确定后退出。
			for node := range init.Nodes {
				if !done[node] {
					blocked = append(blocked, label(node)+": 检测超时")
				}
			}
			sort.Strings(reachable)
			sort.Strings(blocked)
			return reachable, blocked, nil
		case <-ticker.C:
		}
	}
	sort.Strings(reachable)
	sort.Strings(blocked)
	return reachable, blocked, nil
}

// ---- 网络辅助函数 ----

// outboundIP 通过向公网地址「拨号」一个 UDP socket（不实际发包）
// 来确定系统选择的出口本地 IP。
func outboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

// localIPv4s 返回所有非回环网卡上的 IPv4 地址。
func localIPv4s() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		if v4 := ipnet.IP.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	sort.Strings(out)
	return out
}

// nonRoutableCIDRs 是一组不可在公网路由的特殊用途网段，
// 常见于 CGNAT、VPN/代理的虚拟网卡（如 Clash TUN 的 198.18.0.0/15）等。
var nonRoutableCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"100.64.0.0/10",   // 运营商级 NAT (CGNAT)
		"198.18.0.0/15",   // 基准测试保留段 (RFC2544)，常被 VPN/TUN 使用
		"192.0.0.0/24",    // IETF 协议分配
		"192.0.2.0/24",    // 文档示例 TEST-NET-1
		"198.51.100.0/24", // 文档示例 TEST-NET-2
		"203.0.113.0/24",  // 文档示例 TEST-NET-3
		"240.0.0.0/4",     // 保留段
	}
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// isPrivateIP 判断是否为内网/不可路由地址（含 RFC1918、CGNAT、链路本地、保留段等）。
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, n := range nonRoutableCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func publicIP(ctx context.Context) (string, error) {
	var lastErr error
	for _, svc := range publicIPServices {
		ip, err := fetchIP(ctx, svc)
		if err == nil && net.ParseIP(ip) != nil {
			return ip, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func fetchIP(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	return strings.TrimSpace(string(buf[:n])), nil
}

func getJSON(ctx context.Context, url string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}

// ---- 输出 ----

func printHuman(r *result, noPortCheck bool) {
	const (
		green = "\033[32m"
		red   = "\033[31m"
		yellow = "\033[33m"
		bold  = "\033[1m"
		reset = "\033[0m"
	)
	ok := func(b bool) string {
		if b {
			return green + "✓" + reset
		}
		return red + "✗" + reset
	}

	if r.ProxyEnv != "" {
		fmt.Printf("%s⚠ 检测到 VPN/代理 TUN 环境%s：%s\n   路由跟踪 / UPnP 结果可能不准——建议关闭 TUN 或切换为「系统代理」模式后重测。\n\n",
			yellow+bold, reset, r.ProxyEnv)
	}
	fmt.Println(bold + "═══ 公网环境检测 ═══" + reset)
	fmt.Printf("本机网卡 IPv4 : %s\n", strings.Join(r.LocalIPs, ", "))
	fmt.Printf("出口本地 IP   : %s\n", r.OutboundLocalIP)
	fmt.Printf("对外公网 IP   : %s%s%s\n", bold, r.PublicIP, reset)

	fmt.Printf("%s 直连公网 IP\n", ok(r.DirectPublic))
	if r.DirectPublic {
		fmt.Println("   → 本机出口地址就是公网 IP，无 NAT。")
	} else if r.BehindNAT {
		fmt.Printf("%s 处于 NAT 之后（出口本地 IP 为内网或与公网 IP 不一致）\n", yellow+"!"+reset)
	}

	if noPortCheck || !r.PortChecked {
		if r.Route != nil {
			printRoute(r.Route)
		}
		if r.UPnP != nil {
			printUPnP(r.UPnP)
		}
		printNotes(r)
		return
	}

	fmt.Println(bold + "\n═══ 端口外网可达性 ═══" + reset)
	fmt.Printf("检测端口      : %d\n", r.Port)
	fmt.Printf("检测地区      : %s\n", r.Region)
	fmt.Printf("%s 外网可直接访问该端口\n", ok(r.PortReachable))
	if len(r.ReachableNodes) > 0 {
		fmt.Println("   可达节点:")
		for _, n := range r.ReachableNodes {
			fmt.Printf("     %s %s\n", green+"✓"+reset, n)
		}
	}
	if len(r.BlockedNodes) > 0 {
		fmt.Println("   不可达节点:")
		for _, n := range r.BlockedNodes {
			fmt.Printf("     %s %s\n", red+"✗"+reset, n)
		}
	}

	if r.CNCheckURL != "" {
		fmt.Printf("\n%s 中国大陆可达性%s（海外探测无大陆节点，请用浏览器打开下方链接核验）:\n   %s%s%s\n",
			yellow+"⚑"+reset, reset, "\033[36m", r.CNCheckURL, reset)
	}

	fmt.Println(bold + "\n结论: " + reset + verdict(r))
	if r.Route != nil {
		printRoute(r.Route)
	}
	if r.UPnP != nil {
		printUPnP(r.UPnP)
	}
	printNotes(r)
}

func verdict(r *result) string {
	switch {
	case r.PortReachable && r.DirectPublic:
		return "本机持有公网 IP，且端口可被外网直接访问，可对外提供服务。"
	case r.PortReachable && !r.DirectPublic:
		return "虽在 NAT 后，但端口已成功映射/转发，外网可直接访问。"
	case !r.PortReachable && r.DirectPublic:
		return "本机有公网 IP，但该端口外网访问不通——多半被防火墙/安全组拦截。"
	default:
		return "处于 NAT 之后且端口外网不可达——需在路由器做端口转发，或使用内网穿透。"
	}
}

func printNotes(r *result) {
	for _, n := range r.Notes {
		fmt.Printf("\033[33m提示:\033[0m %s\n", n)
	}
}

// maybePause 在终端模式下等待回车，避免双击运行时窗口闪退看不到结果。
func maybePause(force bool) {
	if !force && !shouldAutoPause() {
		return
	}
	fmt.Fprint(os.Stderr, "\n按回车键退出…")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// ---- 本地网页模式 ----

// runWeb 在 127.0.0.1 上启动一个本地服务并自动打开浏览器展示结果，
// 进程会一直运行（窗口不会自动关闭），直到用户关闭窗口或 Ctrl+C。
func runWeb(base detectOptions) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	url := "http://" + ln.Addr().String() + "/"

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	})
	mux.HandleFunc("/api/check", func(w http.ResponseWriter, r *http.Request) {
		o := base
		o.KeepListener = true // 保持端口监听，便于大陆 itdog 链接核验
		q := r.URL.Query()
		if p := q.Get("port"); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				o.Port = n
			}
		}
		if rg := q.Get("region"); rg != "" {
			o.Region = rg
			if nodes, ok := regionNodes[rg]; ok {
				o.Nodes = nodes
			}
		}
		o.NoPortCheck = q.Get("no_port_check") == "1"
		o.NoRoute = q.Get("no_route") == "1"
		o.NoUPnP = q.Get("no_upnp") == "1"
		res := detect(r.Context(), o)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(res)
	})

	fmt.Printf("公网检测已启动：%s\n结果将在浏览器中打开。关闭此窗口即结束程序。\n", url)
	openBrowser(url)
	return http.Serve(ln, mux)
}

// openBrowser 尽力用系统默认浏览器打开 url（失败则忽略，用户可手动访问）。
func openBrowser(url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd, args = "open", []string{url}
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		cmd, args = "xdg-open", []string{url}
	}
	_ = exec.Command(cmd, args...).Start()
}

const indexHTML = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>公网环境检测</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
 .wrap{max-width:1080px;margin:0 auto;padding:14px 18px}
 h1{font-size:18px;margin:0 0 2px}
 .sub{color:#94a3b8;font-size:12px;margin-bottom:12px}
 #out{column-count:2;column-gap:14px}
 @media(max-width:720px){#out{column-count:1}}
 .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:11px 14px;margin:0 0 12px;break-inside:avoid;-webkit-column-break-inside:avoid}
 .card h2{font-size:13px;margin:0 0 8px;color:#cbd5e1}
 .row{display:flex;justify-content:space-between;gap:12px;padding:4px 0;border-bottom:1px solid #283447;font-size:13px}
 .row:last-child{border-bottom:none}
 .row .k{color:#94a3b8}
 .row .v{font-weight:600;font-family:ui-monospace,Menlo,Consolas,monospace;text-align:right;word-break:break-all}
 .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;font-weight:600}
 .ok{background:#064e3b;color:#6ee7b7}
 .bad{background:#7f1d1d;color:#fca5a5}
 .warn{background:#78350f;color:#fcd34d}
 .node{font-size:12px;padding:3px 0;font-family:ui-monospace,monospace}
 .hops{display:flex;flex-wrap:wrap;gap:5px;margin-top:4px}
 .hop{font-size:11px;font-family:ui-monospace,monospace;padding:1px 6px;border-radius:6px;background:#0f172a;border:1px solid #334155;white-space:nowrap}
 .controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
 input,select,button{font-size:14px;padding:7px 10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0}
 button{background:#2563eb;border-color:#2563eb;color:#fff;cursor:pointer;font-weight:600}
 button:hover{background:#1d4ed8}
 button:disabled{opacity:.5;cursor:default}
 a.cn{display:inline-block;margin-top:8px;background:#dc2626;color:#fff;text-decoration:none;padding:7px 12px;border-radius:8px;font-weight:600;font-size:13px}
 .verdict{font-size:13px;line-height:1.5}
 .spin{display:inline-block;width:16px;height:16px;border:2px solid #475569;border-top-color:#60a5fa;border-radius:50%;animation:s .8s linear infinite;vertical-align:-3px;margin-right:8px}
 @keyframes s{to{transform:rotate(360deg)}}
 .note{color:#fcd34d;font-size:13px;margin-top:6px}
 .muted{color:#94a3b8;font-size:12px;line-height:1.5}
 .banner{background:#78350f;color:#fcd34d;border:1px solid #b45309;border-radius:10px;padding:10px 14px;margin-bottom:12px;font-size:13px;line-height:1.5}
</style>
</head>
<body>
<div class="wrap">
 <h1>公网环境检测</h1>
 <div class="sub">检测本机是否直连公网，以及端口能否被外网（含香港 / 中国大陆）直接访问</div>
 <div class="controls">
   <label class="muted">端口</label>
   <input id="port" type="number" placeholder="留空=随机" style="width:120px">
   <label class="muted">地区</label>
   <select id="region">
     <option value="asia">亚洲（港/日/新/印）</option>
     <option value="hk">仅香港</option>
     <option value="global">全球随机</option>
   </select>
   <button id="btn" onclick="run()">重新检测</button>
 </div>
 <div id="warn"></div>
 <div id="out"><div class="card"><span class="spin"></span>检测中，请稍候（约 10–30 秒）…</div></div>
</div>
<script>
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function row(k,v){return '<div class="row"><span class="k">'+esc(k)+'</span><span class="v">'+esc(String(v))+'</span></div>'}
function badge(ok,t,f){return ok?'<span class="badge ok">'+t+'</span>':'<span class="badge bad">'+f+'</span>'}
async function run(){
  var port=document.getElementById('port').value;
  var region=document.getElementById('region').value;
  var out=document.getElementById('out');
  var btn=document.getElementById('btn');
  btn.disabled=true;
  document.getElementById('warn').innerHTML='';
  out.innerHTML='<div class="card"><span class="spin"></span>检测中，请稍候（约 10–30 秒）…</div>';
  try{
    var q=new URLSearchParams(); if(port)q.set('port',port); q.set('region',region);
    var res=await fetch('/api/check?'+q.toString());
    render(await res.json());
  }catch(e){ out.innerHTML='<div class="card bad">检测失败：'+esc(e)+'</div>'; }
  btn.disabled=false;
}
function render(d){
  document.getElementById('warn').innerHTML = d.proxy_env
    ? '<div class="banner">⚠ 检测到 VPN/代理 TUN 环境：'+esc(d.proxy_env)+'。<br>路由跟踪 / UPnP 结果可能不准——建议关闭 TUN，或切换为「系统代理」模式后点「重新检测」。</div>'
    : '';
  var h='';
  h+='<div class="card"><h2>网络环境</h2>';
  h+=row('本机网卡 IP',(d.local_ips||[]).join(', ')||'-');
  h+=row('出口本地 IP',d.outbound_local_ip||'-');
  h+=row('对外公网 IP',d.public_ip||'-');
  h+='<div class="row"><span class="k">是否直连公网</span><span class="v">'+
     (d.direct_public_ip?badge(true,'✓ 直连公网',''):'<span class="badge warn">NAT 之后</span>')+'</span></div>';
  h+='</div>';
  if(d.port_checked){
    h+='<div class="card"><h2>端口外网可达性</h2>';
    h+=row('检测端口',d.port);
    h+=row('检测地区',d.region);
    h+='<div class="row"><span class="k">外网可直接访问</span><span class="v">'+badge(d.port_reachable,'✓ 可达','✗ 不可达')+'</span></div>';
    (d.reachable_nodes||[]).forEach(function(n){h+='<div class="node" style="color:#6ee7b7">✓ '+esc(n)+'</div>'});
    (d.blocked_nodes||[]).forEach(function(n){h+='<div class="node" style="color:#fca5a5">✗ '+esc(n)+'</div>'});
    h+='</div>';
    if(d.cn_check_url){
      h+='<div class="card"><h2>中国大陆可达性</h2>'+
         '<div class="muted">海外探测服务无中国大陆节点。请点击下方按钮，用 itdog（含大陆多节点）从中国大陆实测——'+
         '本程序已保持该端口监听，放心点击。</div>'+
         '<a class="cn" href="'+esc(d.cn_check_url)+'" target="_blank" rel="noopener">🇨🇳 打开 itdog 从大陆检测端口 '+esc(d.port)+'</a></div>';
    }
    if(d.verdict){h+='<div class="card"><h2>结论</h2><div class="verdict">'+esc(d.verdict)+'</div></div>'}
  }
  if(d.route){
    var r=d.route;
    var kc={public:'#6ee7b7',cgnat:'#fca5a5',private:'#fcd34d',timeout:'#64748b'};
    var kt={public:'公网',cgnat:'运营商NAT',private:'内网',timeout:'超时'};
    var cb={yes:['ok','✓ 路由器可控'],no:['bad','✗ 运营商NAT，不可控'],maybe:['warn','! 多层NAT，需逐层设置'],'n/a':['ok','✓ 已直连公网'],unknown:['warn','? 无法判断']}[r.controllable]||['warn','?'];
    h+='<div class="card"><h2>上级网络 / 路由</h2>';
    h+='<div class="row"><span class="k">上级路由器是否可控</span><span class="v"><span class="badge '+cb[0]+'">'+cb[1]+'</span></span></div>';
    if(r.hops_to_public>0){h+=row('到达公网','第 '+r.hops_to_public+' 跳')}
    if(r.gateway){h+=row('默认网关',r.gateway)}
    if(r.hops&&r.hops.length){
      h+='<div class="hops">';
      r.hops.forEach(function(hp){
        h+='<span class="hop" title="'+(kt[hp.kind]||'')+'"><span style="color:#64748b">'+hp.ttl+'</span> <span style="color:'+(kc[hp.kind]||'#94a3b8')+'">'+esc(hp.ip||'*')+'</span></span>';
      });
      h+='</div>';
    }
    h+='<div class="muted" style="margin-top:8px">'+esc(r.note)+'</div></div>';
  }
  if(d.upnp){
    var u=d.upnp;
    h+='<div class="card"><h2>UPnP / 路由器自动映射</h2>';
    if(!u.available){
      h+='<div class="row"><span class="k">UPnP 网关</span><span class="v"><span class="badge warn">未发现</span></span></div>';
    }else{
      h+='<div class="row"><span class="k">UPnP 网关</span><span class="v"><span class="badge ok">✓ '+esc(u.device_name||'已发现')+'</span></span></div>';
      h+='<div class="row"><span class="k">支持自动端口映射</span><span class="v">'+(u.port_mapping?'<span class="badge ok">✓ 是</span>':'—')+'</span></div>';
      if(u.external_ip){
        var wk={public:['ok','公网'],cgnat:['bad','运营商NAT'],private:['warn','内网']}[u.wan_kind]||['warn',''];
        h+='<div class="row"><span class="k">路由器 WAN 外网 IP</span><span class="v">'+esc(u.external_ip)+' <span class="badge '+wk[0]+'">'+wk[1]+'</span></span></div>';
      }
    }
    h+='<div class="muted" style="margin-top:8px">'+esc(u.note)+'</div></div>';
  }
  if(d.notes&&d.notes.length){h+='<div class="card">'+d.notes.map(function(n){return '<div class="note">提示：'+esc(n)+'</div>'}).join('')+'</div>'}
  document.getElementById('out').innerHTML=h;
}
run();
</script>
</body>
</html>`
