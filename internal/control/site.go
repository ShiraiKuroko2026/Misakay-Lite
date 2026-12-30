package control

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

type siteSettings struct {
	Name         string `json:"name"`
	Announcement string `json:"announcement"`
}

func siteETag(settings siteSettings) string {
	data, _ := json.Marshal(settings)
	return fmt.Sprintf(`"site-%x"`, sha256.Sum256(data))
}

func (s *Server) site(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		current := s.siteSettings()
		s.mu.RUnlock()
		w.Header().Set("ETag", siteETag(current))
		writeJSON(w, http.StatusOK, current)
	case http.MethodPut:
		tags := r.Header.Values("If-Match")
		if len(tags) == 0 {
			writeError(w, http.StatusPreconditionRequired, "保存站点设置前请先读取当前版本")
			return
		}
		settings, ok := readRequest[siteSettings](w, r, 32<<10)
		if !ok {
			return
		}
		settings.Name = strings.TrimSpace(settings.Name)
		settings.Announcement = strings.TrimSpace(strings.ReplaceAll(settings.Announcement, "\r\n", "\n"))
		if settings.Name == "" || utf8.RuneCountInString(settings.Name) > 64 || strings.IndexFunc(settings.Name, unicode.IsControl) >= 0 {
			writeError(w, http.StatusUnprocessableEntity, "站点名称须为 1–64 个字符，且不能包含控制字符")
			return
		}
		if utf8.RuneCountInString(settings.Announcement) > 2000 || strings.IndexFunc(settings.Announcement, func(c rune) bool {
			return unicode.IsControl(c) && c != '\n' && c != '\t'
		}) >= 0 {
			writeError(w, http.StatusUnprocessableEntity, "公告最多 2000 个字符，仅允许纯文本和换行")
			return
		}
		s.mu.Lock()
		current := siteETag(s.siteSettings())
		if len(tags) != 1 || strings.TrimSpace(tags[0]) != current {
			s.mu.Unlock()
			w.Header().Set("ETag", current)
			writeError(w, http.StatusPreconditionFailed, "站点设置已被修改，请重新读取后核对")
			return
		}
		next := s.state
		next.Site = &settings
		err := s.commit(next)
		s.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("ETag", siteETag(settings))
		writeJSON(w, http.StatusOK, settings)
	default:
		methodNotAllowed(w, "GET, PUT")
	}
}

// siteSettings 在持有状态锁时读取；旧状态文件使用内置站点名称。
func (s *Server) siteSettings() siteSettings {
	if s.state.Site == nil {
		return siteSettings{Name: "Misakay"}
	}
	return *s.state.Site
}
