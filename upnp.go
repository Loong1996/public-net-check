package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// upnpInfo 描述通过 UPnP/IGD 从网关获取的信息。
type upnpInfo struct {
	Available   bool   `json:"available"`             // 是否发现支持 IGD 的网关
	DeviceName  string `json:"device_name,omitempty"` // 网关设备名
	ExternalIP  string `json:"external_ip,omitempty"` // 路由器 WAN 口对外 IP
	WANKind     string `json:"wan_kind,omitempty"`    // public | private | cgnat
	PortMapping bool   `json:"port_mapping"`          // 是否支持自动端口映射(AddPortMapping)
	Note        string `json:"note"`
}

// UPnP 设备描述 XML 的最小结构（可递归嵌套子设备）。
type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}
type upnpDevice struct {
	FriendlyName string        `xml:"friendlyName"`
	Services     []upnpService `xml:"serviceList>service"`
	Devices      []upnpDevice  `xml:"deviceList>device"`
}
type upnpRoot struct {
	Device upnpDevice `xml:"device"`
}

var extIPRe = regexp.MustCompile(`<NewExternalIPAddress>([^<]*)</NewExternalIPAddress>`)

// detectUPnP 发现网关并查询其 WAN 外网 IP，结合出口公网 IP 给出判断。
func detectUPnP(ctx context.Context, publicIP string) (*upnpInfo, []string) {
	info := &upnpInfo{}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	locations := ssdpSearch(cctx, 3*time.Second)
	if len(locations) == 0 {
		info.Note = "未发现支持 UPnP 的网关（路由器可能未开启 UPnP/IGD，或不支持）。"
		return info, nil
	}

	for _, loc := range locations {
		name, svcType, ctrlURL := findWANService(cctx, loc)
		if ctrlURL == "" {
			continue
		}
		info.Available = true
		info.DeviceName = name
		info.PortMapping = true // 存在 WANIP/PPP 连接服务即支持 AddPortMapping
		if ip := soapExternalIP(cctx, ctrlURL, svcType); ip != "" {
			info.ExternalIP = ip
			info.WANKind = hopKind(net.ParseIP(ip))
		}
		break
	}

	switch {
	case !info.Available:
		info.Note = "发现 UPnP 设备但未找到可用的 WAN 连接服务。"
	case info.ExternalIP == "":
		info.Note = "路由器支持 UPnP（可自动端口映射），但获取 WAN 外网 IP 失败。"
	case info.WANKind == "public" && info.ExternalIP == publicIP:
		info.Note = fmt.Sprintf("路由器支持 UPnP，且 WAN 口就是你的公网 IP（%s）——单层 NAT，"+
			"可自动/手动端口映射直接对外提供服务。", info.ExternalIP)
	case info.WANKind == "public":
		info.Note = fmt.Sprintf("路由器支持 UPnP，WAN 口为公网 IP（%s），可端口映射对外。"+
			"注意它与出口公网 IP（%s）是否一致——不一致可能是多出口/弹性公网 IP。", info.ExternalIP, publicIP)
	case info.WANKind == "cgnat":
		info.Note = fmt.Sprintf("路由器支持 UPnP，但 WAN 口是运营商级 NAT 地址（%s）——"+
			"上层还有运营商 NAT，仅靠此路由器无法暴露到公网。", info.ExternalIP)
	default:
		info.Note = fmt.Sprintf("路由器支持 UPnP，但 WAN 口是内网地址（%s）——"+
			"上层还有一层 NAT（如光猫未桥接），需逐层放通。", info.ExternalIP)
	}
	return info, nil
}

var ssdpSearchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"upnp:rootdevice",
}

// ssdpSearch 通过 SSDP M-SEARCH 组播发现 IGD 网关，返回设备描述 XML 的 LOCATION 列表。
// 会从「默认路由」以及每张私网网卡分别发送，确保多网卡 / VPN-TUN 环境下也能触达 LAN 路由器。
func ssdpSearch(ctx context.Context, wait time.Duration) []string {
	raddr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return nil
	}

	binds := []string{"0.0.0.0"} // 默认路由
	for _, ip := range localIPv4s() {
		if p := net.ParseIP(ip); p != nil && isPrivateIP(p) {
			binds = append(binds, ip) // 各 LAN 网卡
		}
	}

	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		locs []string
		wg   sync.WaitGroup
	)
	for _, b := range binds {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(b), Port: 0})
		if err != nil {
			continue
		}
		for _, st := range ssdpSearchTargets {
			msg := "M-SEARCH * HTTP/1.1\r\n" +
				"HOST: 239.255.255.250:1900\r\n" +
				"MAN: \"ssdp:discover\"\r\n" +
				"MX: 2\r\n" +
				"ST: " + st + "\r\n\r\n"
			conn.WriteToUDP([]byte(msg), raddr)
		}
		conn.SetReadDeadline(deadline)
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			defer c.Close()
			buf := make([]byte, 2048)
			for {
				n, _, err := c.ReadFromUDP(buf)
				if err != nil {
					return // 读超时即结束
				}
				loc := httpHeaderValue(string(buf[:n]), "location")
				if loc == "" {
					continue
				}
				mu.Lock()
				if !seen[loc] {
					seen[loc] = true
					locs = append(locs, loc)
				}
				mu.Unlock()
			}
		}(conn)
	}
	wg.Wait()
	return locs
}

// findWANService 抓取设备描述 XML，递归查找 WAN 连接服务并返回其绝对控制 URL。
func findWANService(ctx context.Context, loc string) (name, svcType, ctrlURL string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var root upnpRoot
	if xml.Unmarshal(body, &root) != nil {
		return
	}
	base, _ := url.Parse(loc)

	var walk func(d upnpDevice) bool
	walk = func(d upnpDevice) bool {
		for _, s := range d.Services {
			if strings.Contains(s.ServiceType, "WANIPConnection") || strings.Contains(s.ServiceType, "WANPPPConnection") {
				name = root.Device.FriendlyName
				svcType = s.ServiceType
				if ref, err := url.Parse(s.ControlURL); err == nil && base != nil {
					ctrlURL = base.ResolveReference(ref).String()
				}
				return true
			}
		}
		for _, sub := range d.Devices {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	walk(root.Device)
	return
}

// soapExternalIP 调用 IGD 的 GetExternalIPAddress 取回路由器 WAN 口外网 IP。
func soapExternalIP(ctx context.Context, ctrlURL, svcType string) string {
	body := `<?xml version="1.0"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:GetExternalIPAddress xmlns:u="` + svcType + `"></u:GetExternalIPAddress></s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ctrlURL, strings.NewReader(body))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+svcType+`#GetExternalIPAddress"`)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if m := extIPRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// httpHeaderValue 从原始 HTTP 响应文本里大小写无关地取某个头部值。
func httpHeaderValue(resp, key string) string {
	key = strings.ToLower(key)
	for _, line := range strings.Split(resp, "\r\n") {
		if i := strings.IndexByte(line, ':'); i > 0 {
			if strings.ToLower(strings.TrimSpace(line[:i])) == key {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}

// printUPnP 以终端形式输出 UPnP 检测结果。
func printUPnP(u *upnpInfo) {
	const (
		green  = "\033[32m"
		red    = "\033[31m"
		yellow = "\033[33m"
		cyan   = "\033[36m"
		bold   = "\033[1m"
		reset  = "\033[0m"
	)
	fmt.Println(bold + "\n═══ UPnP / 路由器自动映射 ═══" + reset)
	if !u.Available {
		fmt.Printf("%s 未发现 UPnP 网关\n%s%s%s\n", yellow+"?"+reset, cyan, u.Note, reset)
		return
	}
	fmt.Printf("%s 发现 UPnP 网关：%s\n", green+"✓"+reset, u.DeviceName)
	if u.ExternalIP != "" {
		tag := map[string]string{
			"public": green + "公网" + reset,
			"cgnat":  red + "运营商NAT" + reset,
			"private": yellow + "内网" + reset,
		}[u.WANKind]
		fmt.Printf("路由器 WAN 外网 IP：%s（%s）\n", u.ExternalIP, tag)
	}
	fmt.Printf("%s%s%s\n", cyan, u.Note, reset)
}
