package topology

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"misakay/pkg/agentproto"
)

func sample() Config {
	return Config{
		Nodes:  []Node{{"hk1", "hk1.example:9443"}, {"hk2", "hk2.example:9443"}, {"sg1", "sg1.example:9443"}, {"jp1", "jp1.example:9443"}, {"jp2", "jp2.example:9443"}},
		Groups: []Group{{"hk", []string{"hk1", "hk2"}}, {"sg", []string{"sg1"}}, {"jp", []string{"jp1", "jp2"}}},
		Lines:  []Line{{"japan", "hk", []string{"jp"}}, {"via-sg", "hk", []string{"sg", "jp"}}},
		Rules:  []Rule{{ID: "direct", Entry: "hk", Protocol: "tcp", Port: 7000, Target: "example.net:443"}, {ID: "relay", Entry: "hk", Line: "via-sg", Protocol: "udp", Port: 7000, Target: "example.net:53"}, {ID: "single", Entry: "hk", Line: "japan", Protocol: "tcp", Port: 7001, Target: "example.net:443"}},
	}
}

func TestCompileRoutes(t *testing.T) {
	s, err := Compile(sample(), 12)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"hk1", "hk2"} {
		entry := s[id]
		if entry.Revision != 12 || len(entry.Entries) != 3 || entry.Entries[0].Target != "example.net:443" || len(entry.Entries[0].Next) != 0 {
			t.Fatalf("入口 %s 的直出配置无效: %+v", id, entry)
		}
		if e := entry.Entries[1]; len(e.Next) != 1 || e.Next[0].ID != "sg1" || e.Hop.Step != 1 || e.Target != "" {
			t.Fatalf("入口 %s 的多跳配置无效: %+v", id, e)
		}
		if len(entry.Entries[2].Next) != 2 {
			t.Fatalf("单跳线路未包含两个出口: %+v", entry.Entries[2])
		}
	}
	for _, id := range []string{"jp1", "jp2"} {
		hops := s[id].Hops
		if len(hops) != 2 || !slices.Equal(hops[0].AllowedPeers, []string{"sg1"}) || hops[0].Request.Step != 2 || hops[0].Target != "example.net:53" {
			t.Fatalf("出口 %s 的多跳配置无效: %+v", id, hops)
		}
	}
}

func TestCompileRejectsForeignLineAndPortCollision(t *testing.T) {
	cfg := sample()
	cfg.Rules[1].Entry = "sg"
	if _, err := Compile(cfg, 1); err == nil {
		t.Fatal("不应允许选择其他入口组的线路")
	}
	cfg = sample()
	cfg.Groups[1].Nodes = append(cfg.Groups[1].Nodes, "hk2")
	cfg.Rules[2].Entry, cfg.Rules[2].Line, cfg.Rules[2].Port = "sg", "", 7000
	if _, err := Compile(cfg, 1); err == nil {
		t.Fatal("不应允许重叠节点组监听同一个 TCP 端口")
	}
}

func TestCompileEmptyGroupUntilEnrollment(t *testing.T) {
	full, err := Compile(sample(), 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		emptyGroup int
		suspended  []string
	}{
		{"entry", 0, []string{"direct", "relay", "single"}},
		{"first hop", 1, []string{"relay"}},
		{"last hop", 2, []string{"relay", "single"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sample()
			group := &cfg.Groups[tc.emptyGroup]
			members, allNodes := group.Nodes, cfg.Nodes
			group.Nodes = nil
			cfg.Nodes = slices.DeleteFunc(slices.Clone(allNodes), func(n Node) bool {
				return slices.Contains(members, n.ID)
			})

			got, err := Compile(cfg, 1)
			if err != nil {
				t.Fatal(err)
			}
			want := make(map[string]agentproto.Snapshot)
			for _, n := range cfg.Nodes {
				s := agentproto.Snapshot{Revision: 1}
				for _, e := range full[n.ID].Entries {
					if !slices.Contains(tc.suspended, e.RuleID) {
						s.Entries = append(s.Entries, e)
					}
				}
				for _, h := range full[n.ID].Hops {
					if !slices.Contains(tc.suspended, h.Request.Route) {
						s.Hops = append(s.Hops, h)
					}
				}
				want[n.ID] = s
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("snapshots before enrollment: got %+v, want %+v", got, want)
			}

			group.Nodes, cfg.Nodes = members, allNodes
			got, err = Compile(cfg, 2)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, full) {
				t.Fatalf("snapshots after enrollment: got %+v, want %+v", got, full)
			}
		})
	}
}

func TestCompileStillValidatesSuspendedRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"empty entry port conflict", func(c *Config) {
			c.Groups[0].Nodes = nil
			c.Rules[1].Protocol = "tcp"
		}, `入口组 "hk" 上规则 "direct" 和 "relay" 监听冲突`},
		{"overlapping entry port conflict", func(c *Config) {
			c.Groups[2].Nodes = append(c.Groups[2].Nodes, "hk2")
			c.Rules[2].Entry, c.Rules[2].Line, c.Rules[2].Protocol, c.Rules[2].Port = "jp", "", "udp", 7000
		}, `节点 "hk2" 上规则 "relay" 和 "single" 监听冲突`},
		{"missing line", func(c *Config) {
			c.Groups[0].Nodes = nil
			c.Rules[1].Line = "missing"
		}, `规则 "relay" 的线路不属于入口组`},
		{"missing later group", func(c *Config) {
			c.Lines[1].Via[1] = "missing"
		}, `线路 "via-sg" 的组 "missing" 重复或不存在`},
		{"invalid target", func(c *Config) {
			c.Rules[1].Target = "invalid"
		}, `规则 "relay" 重复或入口、协议、端口、目标无效`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sample()
			cfg.Groups[1].Nodes = nil
			tc.change(&cfg)
			if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Compile() error = %v, want %q", err, tc.want)
			}
		})
	}
}
