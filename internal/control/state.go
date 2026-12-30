package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"misakay/internal/topology"
	"misakay/pkg/agentproto"
)

const maxStateSize = 64 << 20

type diskState struct {
	Config     *topology.Config               `json:"config"`
	Revision   uint64                         `json:"revision"`
	Reports    map[string]nodeReport          `json:"reports,omitempty"`
	Managed    map[string]managedNode         `json:"managed,omitempty"`
	Installers map[string]installerCredential `json:"installers,omitempty"`
	Site       *siteSettings                  `json:"site,omitempty"`
	Traffic    map[string]trafficDay          `json:"traffic,omitempty"`
}

type nodeReport struct {
	Status          agentproto.NodeStatus     `json:"status"`
	LastSeen        time.Time                 `json:"last_seen"`
	TrafficBaseline *agentproto.TrafficSample `json:"traffic_baseline,omitempty"`
}

func openState(path string) (string, diskState, map[string]agentproto.Snapshot, error) {
	if path == "" {
		return "", diskState{}, nil, errors.New("状态文件路径不能为空")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", diskState{}, nil, fmt.Errorf("解析状态文件路径: %w", err)
	}
	state, err := loadState(path)
	if err != nil {
		return "", diskState{}, nil, fmt.Errorf("读取状态文件 %q: %w", path, err)
	}
	snapshots, err := compileState(state)
	if err != nil {
		return "", diskState{}, nil, fmt.Errorf("状态文件配置无效: %w", err)
	}
	for id, report := range state.Reports {
		if _, ok := snapshots[id]; !ok || report.LastSeen.IsZero() {
			return "", diskState{}, nil, fmt.Errorf("状态文件内节点 %q 的上报记录无效", id)
		}
		report.LastSeen = report.LastSeen.UTC()
		state.Reports[id] = report
	}
	return path, state, snapshots, nil
}

func loadState(path string) (diskState, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		parent, err := os.Stat(filepath.Dir(path))
		if err != nil {
			return diskState{}, err
		}
		if !parent.IsDir() {
			return diskState{}, errors.New("状态文件的父路径不是目录")
		}
		return diskState{Config: &topology.Config{}}, nil
	}
	if err != nil {
		return diskState{}, err
	}
	if !info.Mode().IsRegular() {
		return diskState{}, errors.New("状态文件必须是普通文件，不能是符号链接")
	}
	f, err := os.Open(path)
	if err != nil {
		return diskState{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return diskState{}, err
	}
	if !os.SameFile(info, opened) {
		return diskState{}, errors.New("打开期间状态文件发生变化")
	}
	// On Windows, the state directory's ACL controls access to temporary and final files.
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0077 != 0 {
		if err := f.Chmod(0600); err != nil {
			return diskState{}, fmt.Errorf("收紧状态文件权限: %w", err)
		}
	}
	limited := &io.LimitedReader{R: f, N: maxStateSize + 1}
	state, err := decodeObject[diskState](limited)
	if limited.N == 0 {
		return diskState{}, errors.New("状态文件超过大小限制")
	}
	if err != nil {
		return diskState{}, err
	}
	if state.Config == nil {
		return diskState{}, errors.New("状态文件缺少 config")
	}
	return state, nil
}

func saveState(path string, state diskState) error {
	var data bytes.Buffer
	if err := json.NewEncoder(&data).Encode(state); err != nil {
		return err
	}
	if data.Len() > maxStateSize {
		return errors.New("状态文件超过大小限制")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".misakay-state-*") // 0600 on Unix
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := data.WriteTo(f)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return writeErr
	}
	return replaceStateFile(f.Name(), path)
}
