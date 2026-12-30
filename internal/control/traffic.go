package control

import (
	"math"
	"net/http"
	"time"

	"misakay/pkg/agentproto"
)

var trafficZone = time.FixedZone("UTC+08:00", 8*60*60)

type trafficDay struct {
	Date          string `json:"date"`
	UploadBytes   uint64 `json:"upload_bytes"`
	DownloadBytes uint64 `json:"download_bytes"`
	Sampled       bool   `json:"sampled"`
}

type trafficOverview struct {
	Timezone       string     `json:"timezone"`
	Today          trafficDay `json:"today"`
	Yesterday      trafficDay `json:"yesterday"`
	ReportingNodes int        `json:"reporting_nodes"`
}

func trafficDates(now time.Time) (today, yesterday string) {
	local := now.In(trafficZone)
	return local.Format(time.DateOnly), local.AddDate(0, 0, -1).Format(time.DateOnly)
}

func (s *Server) trafficSummary(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	s.mu.RLock()
	overview := s.trafficOverview(time.Now())
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, overview)
}

func (s *Server) trafficOverview(now time.Time) trafficOverview {
	today, yesterday := trafficDates(now)
	out := trafficOverview{Timezone: trafficZone.String(), Today: s.state.Traffic[today], Yesterday: s.state.Traffic[yesterday]}
	out.Today.Date, out.Yesterday.Date = today, yesterday
	for _, report := range s.state.Reports {
		if report.Status.Traffic != nil && now.Sub(report.LastSeen) <= 45*time.Second {
			out.ReportingNodes++
		}
	}
	return out
}

// 按控制端接收增量的日期计入，避免依赖不同节点的本地时区。
func recordTraffic(next *diskState, id string, sample *agentproto.TrafficSample, now time.Time) {
	if sample == nil || sample.StartedAt.IsZero() {
		return
	}
	previous := next.Reports[id].TrafficBaseline
	up, down := sample.UploadBytes, sample.DownloadBytes
	if previous != nil {
		switch {
		case sample.StartedAt.Before(previous.StartedAt):
			return // 拒绝迟到的旧进程样本，避免重复累计。
		case sample.StartedAt.Equal(previous.StartedAt):
			if up < previous.UploadBytes || down < previous.DownloadBytes {
				return
			}
			up -= previous.UploadBytes
			down -= previous.DownloadBytes
		}
	}
	today, yesterday := trafficDates(now)
	day := next.Traffic[today]
	day.Date, day.Sampled = today, true
	day.UploadBytes += min(up, math.MaxUint64-day.UploadBytes)
	day.DownloadBytes += min(down, math.MaxUint64-day.DownloadBytes)
	bucket := map[string]trafficDay{today: day}
	if old, ok := next.Traffic[yesterday]; ok {
		bucket[yesterday] = old
	}
	next.Traffic = bucket
	report := next.Reports[id]
	report.TrafficBaseline = sample
	next.Reports[id] = report
}
