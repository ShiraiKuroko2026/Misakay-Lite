package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"misakay/internal/relay"
	"misakay/pkg/agentproto"
)

const snapshotLimit = 16 << 20

var (
	nodeID           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	processStartedAt = time.Now().UTC()
)

type options struct {
	id, server, cert, key, nodeCA, serverCA, identity string
	peerListen, bind, cache                           string
	poll                                              time.Duration
	allowPrivate                                      bool
}

func parseOptions(args []string) (options, error) {
	var o options
	f := flag.NewFlagSet("misakay-agent", flag.ContinueOnError)
	f.StringVar(&o.id, "id", "", "节点 ID，须与节点证书的 DNS SAN 一致")
	f.StringVar(&o.server, "server", "", "控制端 HTTPS 根地址")
	f.StringVar(&o.cert, "cert", "", "节点证书 PEM，须支持服务端和客户端认证")
	f.StringVar(&o.key, "key", "", "节点私钥 PEM")
	f.StringVar(&o.nodeCA, "node-ca", "", "节点 CA PEM")
	f.StringVar(&o.identity, "identity", "", "已注册的节点身份文件；替代 -id、-cert、-key、-node-ca")
	f.StringVar(&o.serverCA, "server-ca", "", "控制端 CA PEM；留空使用系统根证书")
	f.StringVar(&o.peerListen, "peer-listen", "", "接收节点间中继的 TLS 地址；留空禁用入站中继")
	f.StringVar(&o.bind, "bind", "127.0.0.1", "转发规则监听 IP；对外提供服务时显式指定公网或通配地址")
	f.StringVar(&o.cache, "cache", "misakay-agent.json", "最后生效快照；每个节点使用独立、仅服务账户可写的路径")
	f.DurationVar(&o.poll, "poll", 15*time.Second, "更新快照并上报心跳的间隔")
	f.BoolVar(&o.allowPrivate, "allow-private-targets", false, "允许转发到私网和回环目标，仅用于受信环境")
	if err := f.Parse(args); err != nil {
		return o, err
	}
	origin, err := canonicalOrigin(o.server)
	if err != nil {
		return o, err
	}
	if f.NArg() != 0 || o.cache == "" || o.poll <= 0 || net.ParseIP(o.bind) == nil {
		return o, errors.New("请提供有效的 -bind、-cache 和 -poll，且不要传递位置参数")
	}
	if o.identity != "" {
		o.server = origin
		manual := false
		f.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "id", "cert", "key", "node-ca":
				manual = true
			}
		})
		if manual {
			return o, errors.New("-identity 不能与 -id、-cert、-key 或 -node-ca 同时使用")
		}
	} else {
		if !nodeID.MatchString(o.id) || o.cert == "" || o.key == "" || o.nodeCA == "" {
			return o, errors.New("请提供 -identity，或提供有效的 -id、-cert、-key 和 -node-ca")
		}
		// Keep the cache source stable for existing manually configured agents.
		o.server = strings.TrimSuffix(o.server, "/")
	}
	return o, nil
}

func certPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s 不包含有效的 CA 证书", path)
	}
	return p, nil
}

type cachedSnapshot struct {
	Source string              `json:"source"`
	Config agentproto.Snapshot `json:"config"`
}

func readJSON(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, snapshotLimit+1))
	if err != nil {
		return err
	}
	if len(data) > snapshotLimit {
		return errors.New("配置快照超过大小限制")
	}
	return json.Unmarshal(data, v)
}

func restore(path, source string, apply func(agentproto.Snapshot) error) (uint64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var c cachedSnapshot
	if err := readJSON(f, &c); err != nil {
		return 0, err
	}
	if c.Source != source || c.Config.Revision == 0 {
		return 0, errors.New("缓存不属于当前控制端和节点，或版本无效")
	}
	if err := apply(c.Config); err != nil {
		return 0, err
	}
	return c.Config.Revision, nil
}

func save(path string, c cachedSnapshot) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".misakay-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := json.NewEncoder(f).Encode(c); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type synchronizer struct {
	client        *http.Client
	source, cache string
	apply         func(agentproto.Snapshot) error
	trafficTotals func() (upload, download uint64)
	applied       uint64
	pending       *cachedSnapshot
}

var errRevoked = errors.New("节点已撤销")

func (s *synchronizer) fetch(ctx context.Context) (agentproto.Snapshot, error) {
	var snap agentproto.Snapshot
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.source+"/snapshot", nil)
	if err != nil {
		return snap, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return snap, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		return snap, errRevoked
	}
	if resp.StatusCode != http.StatusOK {
		return snap, fmt.Errorf("读取快照 HTTP %d", resp.StatusCode)
	}
	err = readJSON(resp.Body, &snap)
	if err == nil && snap.Revision == 0 {
		err = errors.New("快照版本无效")
	}
	return snap, err
}

func (s *synchronizer) sync(ctx context.Context) error {
	snap, err := s.fetch(ctx)
	if errors.Is(err, errRevoked) {
		return s.clearRevokedCache()
	}
	if err == nil && snap.Revision != s.applied {
		if applyErr := s.apply(snap); applyErr != nil {
			err = fmt.Errorf("应用版本 %d: %w", snap.Revision, applyErr)
		} else {
			s.applied = snap.Revision
			s.pending = &cachedSnapshot{Source: s.source, Config: snap}
			log.Printf("已应用配置版本 %d", s.applied)
		}
	}
	if s.pending != nil {
		if saveErr := save(s.cache, *s.pending); saveErr != nil {
			err = errors.Join(err, fmt.Errorf("保存已生效快照: %w", saveErr))
		} else {
			s.pending = nil
		}
	}
	status := agentproto.NodeStatus{AppliedRevision: s.applied}
	if s.trafficTotals != nil {
		upload, download := s.trafficTotals()
		status.Traffic = &agentproto.TrafficSample{
			StartedAt: processStartedAt, UploadBytes: upload, DownloadBytes: download,
		}
	}
	if err != nil {
		message := []rune(err.Error())
		status.Error = string(message[:min(len(message), 1024)])
	}
	payload, marshalErr := json.Marshal(status)
	if marshalErr != nil {
		return errors.Join(err, marshalErr)
	}
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, s.source+"/status", bytes.NewReader(payload))
	if reqErr != nil {
		return errors.Join(err, reqErr)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, postErr := s.client.Do(req)
	if postErr != nil {
		return errors.Join(err, postErr)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		return s.clearRevokedCache()
	}
	if resp.StatusCode != http.StatusNoContent {
		return errors.Join(err, fmt.Errorf("上报状态 HTTP %d", resp.StatusCode))
	}
	return err
}

func (s *synchronizer) clearRevokedCache() error {
	s.pending = nil
	if err := os.Remove(s.cache); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errRevoked, fmt.Errorf("删除快照缓存: %w", err))
	}
	return errRevoked
}

func newControlClient(serverCA string, config *tls.Config) (*http.Client, error) {
	if serverCA != "" {
		roots, err := certPool(serverCA)
		if err != nil {
			return nil, err
		}
		config.RootCAs = roots
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func run(ctx context.Context, o options) error {
	var cert tls.Certificate
	var nodes *x509.CertPool
	var err error
	if o.identity != "" {
		identity, err := readIdentity(o.identity, o.server)
		if err != nil {
			return err
		}
		cert, nodes, err = identity.credentials()
		if err != nil {
			return err
		}
		o.id = identity.ID
	} else {
		cert, err = tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.Join(cert.Leaf.DNSNames, ","), o.id) {
			return errors.New("节点证书须且只能包含当前节点 ID 对应的 DNS SAN")
		}
		nodes, err = certPool(o.nodeCA)
		if err != nil {
			return err
		}
	}
	baseTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	client, err := newControlClient(o.serverCA, baseTLS.Clone())
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	peerTLS := baseTLS.Clone()
	peerTLS.RootCAs = nodes
	var listener net.Listener
	if o.peerListen != "" {
		tcp, err := net.Listen("tcp", o.peerListen)
		if err != nil {
			return fmt.Errorf("监听节点中继: %w", err)
		}
		incoming := baseTLS.Clone()
		incoming.ClientCAs = nodes
		incoming.ClientAuth = tls.RequireAndVerifyClientCert
		listener = tls.NewListener(tcp, incoming)
		log.Printf("节点中继 TLS 监听 %s", tcp.Addr())
	}
	engine := relay.New(o.bind, listener, peerTLS, o.allowPrivate)
	defer engine.Close()
	s := synchronizer{
		client: client,
		source: o.server + "/api/v1/agent/" + url.PathEscape(o.id), cache: o.cache, apply: engine.Apply,
		trafficTotals: engine.TrafficTotals,
	}
	s.applied, err = restore(s.cache, s.source, s.apply)
	if err != nil {
		log.Printf("未恢复配置缓存: %v", err)
	} else if s.applied != 0 {
		log.Printf("已恢复配置缓存版本 %d", s.applied)
	}
	ticker := time.NewTicker(o.poll)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.sync(ctx); err != nil {
			if errors.Is(err, errRevoked) {
				log.Printf("同步配置: %v，停止转发", err)
				return nil
			}
			if ctx.Err() == nil {
				log.Printf("同步配置: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

func runCLI(ctx context.Context, args []string, stdin io.Reader) error {
	if len(args) > 0 && args[0] == "enroll" {
		o, err := parseEnrollOptions(args[1:])
		if err != nil {
			return err
		}
		return enroll(ctx, o, stdin)
	}
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	o, err := parseOptions(args)
	if err != nil {
		return err
	}
	return run(ctx, o)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runCLI(ctx, os.Args[1:], os.Stdin); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
