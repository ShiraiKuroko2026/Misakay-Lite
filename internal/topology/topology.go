package topology

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"misakay/pkg/agentproto"
)

type Node struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}
type Group struct {
	ID    string   `json:"id"`
	Nodes []string `json:"nodes"`
}
type Line struct {
	ID    string   `json:"id"`
	Entry string   `json:"entry"`
	Via   []string `json:"via"`
}
type Rule struct {
	ID       string `json:"id"`
	Entry    string `json:"entry"`
	Line     string `json:"line,omitempty"`
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
}
type Config struct {
	Nodes  []Node  `json:"nodes"`
	Groups []Group `json:"groups"`
	Lines  []Line  `json:"lines"`
	Rules  []Rule  `json:"rules"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func ValidAddress(addr string) bool {
	h, p, err := net.SplitHostPort(addr)
	n, numErr := strconv.ParseUint(p, 10, 16)
	return err == nil && numErr == nil && n > 0 && h != "" && !strings.ContainsAny(h, " /\\\r\n\t")
}

// Compile 校验引用、各跳与监听端口，再为每台节点生成完整快照。
func Compile(c Config, rev uint64) (map[string]agentproto.Snapshot, error) {
	nodes := make(map[string]Node)
	groups := make(map[string]Group)
	lines := make(map[string]Line)
	out := make(map[string]agentproto.Snapshot)
	for _, n := range c.Nodes {
		if !identifier.MatchString(n.ID) || nodes[n.ID].ID != "" || !ValidAddress(n.Address) {
			return nil, fmt.Errorf("节点 %q 重复或地址无效", n.ID)
		}
		nodes[n.ID] = n
		out[n.ID] = agentproto.Snapshot{Revision: rev}
	}
	for _, g := range c.Groups {
		if !identifier.MatchString(g.ID) || groups[g.ID].ID != "" {
			return nil, fmt.Errorf("节点组 %q 重复或无效", g.ID)
		}
		seen := make(map[string]bool)
		for _, id := range g.Nodes {
			if seen[id] || nodes[id].ID == "" {
				return nil, fmt.Errorf("组 %q 的节点 %q 重复或不存在", g.ID, id)
			}
			seen[id] = true
		}
		groups[g.ID] = g
	}
	for _, l := range c.Lines {
		if !identifier.MatchString(l.ID) || lines[l.ID].ID != "" || groups[l.Entry].ID == "" || len(l.Via) < 1 || len(l.Via) > 8 {
			return nil, fmt.Errorf("线路 %q 重复或入口、跳数无效", l.ID)
		}
		seen := map[string]bool{l.Entry: true}
		for _, id := range l.Via {
			if seen[id] || groups[id].ID == "" {
				return nil, fmt.Errorf("线路 %q 的组 %q 重复或不存在", l.ID, id)
			}
			seen[id] = true
		}
		lines[l.ID] = l
	}
	peers := func(group string) []agentproto.Peer {
		ids := groups[group].Nodes
		ps := make([]agentproto.Peer, 0, len(ids))
		for _, id := range ids {
			ps = append(ps, agentproto.Peer{ID: id, Address: nodes[id].Address})
		}
		return ps
	}
	seen := make(map[string]bool)
	type listenKey struct {
		id, proto string
		port      uint16
	}
	groupPorts := make(map[listenKey]string)
	nodePorts := make(map[listenKey]string)
	for _, r := range c.Rules {
		if !identifier.MatchString(r.ID) || seen[r.ID] || groups[r.Entry].ID == "" || r.Port == 0 || !ValidAddress(r.Target) || (r.Protocol != "tcp" && r.Protocol != "udp") {
			return nil, fmt.Errorf("规则 %q 重复或入口、协议、端口、目标无效", r.ID)
		}
		seen[r.ID] = true
		l := lines[r.Line]
		if r.Line != "" && (l.ID == "" || l.Entry != r.Entry) {
			return nil, fmt.Errorf("规则 %q 的线路不属于入口组", r.ID)
		}

		entryNodes := groups[r.Entry].Nodes
		key := listenKey{r.Entry, r.Protocol, r.Port}
		if conflict := groupPorts[key]; conflict != "" {
			return nil, fmt.Errorf("入口组 %q 上规则 %q 和 %q 监听冲突", r.Entry, conflict, r.ID)
		}
		groupPorts[key] = r.ID
		for _, id := range entryNodes {
			key := listenKey{id, r.Protocol, r.Port}
			if conflict := nodePorts[key]; conflict != "" {
				return nil, fmt.Errorf("节点 %q 上规则 %q 和 %q 监听冲突", id, conflict, r.ID)
			}
			nodePorts[key] = r.ID
		}

		e := agentproto.Entry{RuleID: r.ID, Protocol: r.Protocol, Port: r.Port, Target: r.Target}
		if r.Line != "" {
			if len(entryNodes) == 0 || slices.ContainsFunc(l.Via, func(group string) bool {
				return len(groups[group].Nodes) == 0
			}) {
				continue
			}
			e.Target, e.Next, e.Hop = "", peers(l.Via[0]), agentproto.HopRequest{Route: r.ID, Step: 1}
			previous := r.Entry
			for i, group := range l.Via {
				h := agentproto.Hop{Request: agentproto.HopRequest{Route: r.ID, Step: uint8(i + 1)}, Protocol: r.Protocol, AllowedPeers: groups[previous].Nodes}
				if i+1 == len(l.Via) {
					h.Target = r.Target
				} else {
					h.Next = peers(l.Via[i+1])
				}
				for _, id := range groups[group].Nodes {
					s := out[id]
					s.Hops = append(s.Hops, h)
					out[id] = s
				}
				previous = group
			}
		}
		for _, id := range entryNodes {
			s := out[id]
			s.Entries = append(s.Entries, e)
			out[id] = s
		}
	}
	return out, nil
}
