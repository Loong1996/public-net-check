package main

import "testing"

func hops(specs ...[2]string) []hop {
	var out []hop
	for i, s := range specs {
		out = append(out, hop{TTL: i + 1, IP: s[0], Kind: s[1]})
	}
	return out
}

func TestAnalyzeRoute(t *testing.T) {
	cases := []struct {
		name         string
		hops         []hop
		controllable string
		hopsToPublic int
		hasCGNAT     bool
	}{
		{
			name:         "单层NAT-家用路由器可控",
			hops:         hops([2]string{"192.168.1.1", "private"}, [2]string{"203.0.0.1", "public"}),
			controllable: "yes",
			hopsToPublic: 2,
		},
		{
			name:         "运营商级NAT-不可控",
			hops:         hops([2]string{"192.168.1.1", "private"}, [2]string{"100.64.0.1", "cgnat"}, [2]string{"203.0.0.1", "public"}),
			controllable: "no",
			hopsToPublic: 3,
			hasCGNAT:     true,
		},
		{
			name:         "双层NAT-光猫加路由器",
			hops:         hops([2]string{"192.168.1.1", "private"}, [2]string{"10.0.0.1", "private"}, [2]string{"203.0.0.1", "public"}),
			controllable: "maybe",
			hopsToPublic: 3,
		},
		{
			name:         "直连公网",
			hops:         hops([2]string{"203.0.0.1", "public"}),
			controllable: "n/a",
			hopsToPublic: 1,
		},
		{
			name:         "全程超时-无法判断",
			hops:         hops([2]string{"", "timeout"}, [2]string{"", "timeout"}),
			controllable: "unknown",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ri := analyzeRoute(c.hops)
			if ri.Controllable != c.controllable {
				t.Errorf("Controllable = %q, 期望 %q", ri.Controllable, c.controllable)
			}
			if ri.HopsToPublic != c.hopsToPublic {
				t.Errorf("HopsToPublic = %d, 期望 %d", ri.HopsToPublic, c.hopsToPublic)
			}
			if ri.HasCGNAT != c.hasCGNAT {
				t.Errorf("HasCGNAT = %v, 期望 %v", ri.HasCGNAT, c.hasCGNAT)
			}
		})
	}
}

func TestParseHops(t *testing.T) {
	// 典型 macOS/Linux traceroute -n 输出
	out := `traceroute to 1.1.1.1 (1.1.1.1), 12 hops max
 1  192.168.1.1  1.234 ms
 2  100.64.0.1  8.5 ms
 3  *
 4  1.1.1.1  10.2 ms`
	h := parseHops(out)
	if len(h) != 4 {
		t.Fatalf("解析出 %d 跳，期望 4", len(h))
	}
	if h[0].IP != "192.168.1.1" || h[0].Kind != "private" {
		t.Errorf("hop1 = %+v", h[0])
	}
	if h[1].Kind != "cgnat" {
		t.Errorf("hop2 应为 cgnat, 实际 %+v", h[1])
	}
	if h[2].IP != "" || h[2].Kind != "timeout" {
		t.Errorf("hop3 应为超时, 实际 %+v", h[2])
	}
	if h[3].Kind != "public" {
		t.Errorf("hop4 应为 public, 实际 %+v", h[3])
	}
}
