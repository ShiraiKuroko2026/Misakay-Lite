package agentproto

import "time"

// Snapshot 是控制端为单个节点生成的完整配置。
type Snapshot struct {
	Revision uint64  `json:"revision"`
	Entries  []Entry `json:"entries"`
	Hops     []Hop   `json:"hops"`
}

type Entry struct {
	RuleID   string     `json:"rule_id"`
	Protocol string     `json:"protocol"`
	Port     uint16     `json:"port"`
	Target   string     `json:"target,omitempty"`
	Next     []Peer     `json:"next,omitempty"`
	Hop      HopRequest `json:"hop,omitempty"`
}

type Hop struct {
	Request      HopRequest `json:"request"`
	Protocol     string     `json:"protocol"`
	AllowedPeers []string   `json:"allowed_peers"`
	Target       string     `json:"target,omitempty"`
	Next         []Peer     `json:"next,omitempty"`
}

type HopRequest struct {
	Route string `json:"route"`
	Step  uint8  `json:"step"`
}

type Peer struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}

type NodeStatus struct {
	AppliedRevision uint64         `json:"applied_revision"`
	Error           string         `json:"error,omitempty"`
	Traffic         *TrafficSample `json:"traffic,omitempty"`
}

type TrafficSample struct {
	StartedAt     time.Time `json:"started_at"`
	UploadBytes   uint64    `json:"upload_bytes"`
	DownloadBytes uint64    `json:"download_bytes"`
}
