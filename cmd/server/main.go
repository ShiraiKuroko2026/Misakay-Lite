package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"misakay/internal/control"
)

type options struct {
	listen, agentListen, state        string
	agentTLSCert, agentTLSKey, nodeCA string
	adminToken                        string
}

func parseOptions(args []string, envToken string, output io.Writer) (options, error) {
	var opts options
	flags := flag.NewFlagSet("misakay-server", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&opts.listen, "listen", "127.0.0.1:8080", "Web 管理台 HTTP 监听地址（远程管理请在前方配置 HTTPS 反向代理）")
	flags.StringVar(&opts.agentListen, "agent-listen", "127.0.0.1:8443", "Agent HTTPS 监听地址（Agent 直连或使用 TCP 透传）")
	flags.StringVar(&opts.state, "state", "misakay-state.json", "JSON 状态文件（使用仅服务账户可写的目录；Windows 请限制目录 ACL）")
	flags.StringVar(&opts.agentTLSCert, "agent-tls-cert", "", "Agent HTTPS 服务端证书 PEM 文件")
	flags.StringVar(&opts.agentTLSKey, "agent-tls-key", "", "Agent HTTPS 服务端私钥 PEM 文件")
	flags.StringVar(&opts.nodeCA, "node-ca", "", "验证节点客户端证书的 CA PEM 文件")
	flags.StringVar(&opts.adminToken, "admin-token", "", "管理员 Bearer token（至少 32 字符，建议通过 MISAKAY_ADMIN_TOKEN 提供）")
	// 默认诊断会原样输出未知参数，可能泄露凭据。
	flags.SetOutput(io.Discard)
	err := flags.Parse(args)
	flags.SetOutput(output)
	if errors.Is(err, flag.ErrHelp) {
		flags.Usage()
		return options{}, err
	}
	if err != nil || flags.NArg() != 0 {
		return options{}, errors.New("命令行参数无效，请使用 -help 查看用法")
	}
	var missing []string
	for _, item := range []struct{ flag, value string }{
		{"-agent-tls-cert", opts.agentTLSCert}, {"-agent-tls-key", opts.agentTLSKey}, {"-node-ca", opts.nodeCA},
	} {
		if strings.TrimSpace(item.value) == "" {
			missing = append(missing, item.flag)
		}
	}
	if opts.adminToken == "" {
		opts.adminToken = envToken
	}
	if opts.adminToken == "" {
		missing = append(missing, "-admin-token 或 MISAKAY_ADMIN_TOKEN")
	}
	if len(missing) != 0 {
		return options{}, fmt.Errorf("缺少必填参数：%s", strings.Join(missing, "、"))
	}
	if err := control.ValidateAdminToken(opts.adminToken); err != nil {
		return options{}, err
	}
	for _, item := range []struct{ flag, value string }{
		{"-listen", opts.listen}, {"-agent-listen", opts.agentListen}, {"-state", opts.state},
	} {
		if strings.TrimSpace(item.value) == "" {
			return options{}, fmt.Errorf("%s 不能为空", item.flag)
		}
	}
	return opts, nil
}

func newHTTPServers(opts options) (web, agent *http.Server, err error) {
	cert, err := tls.LoadX509KeyPair(opts.agentTLSCert, opts.agentTLSKey)
	if err != nil {
		return nil, nil, fmt.Errorf("加载 -agent-tls-cert/-agent-tls-key: %w", err)
	}
	pem, err := os.ReadFile(opts.nodeCA)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 -node-ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, nil, errors.New("-node-ca 不包含有效的 PEM 证书")
	}
	api, err := control.NewWithEnrollment(opts.state, opts.adminToken, control.EnrollmentConfig{
		PublicURL: os.Getenv("MISAKAY_PUBLIC_URL"), NodeCAKey: os.Getenv("MISAKAY_NODE_CA_KEY"),
		AgentDir: os.Getenv("MISAKAY_AGENT_DIR"), ServerCA: os.Getenv("MISAKAY_SERVER_CA"),
	}, pem)
	if err != nil {
		return nil, nil, err
	}
	handler, err := withWebUI(api.WebHandler())
	if err != nil {
		return nil, nil, fmt.Errorf("加载 Web 面板: %w", err)
	}
	newServer := func(addr string, handler http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    32 << 10,
		}
	}
	web = newServer(opts.listen, handler)
	agent = newServer(opts.agentListen, api.AgentHandler())
	agent.TLSConfig = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
	}
	return web, agent, nil
}

func serve(web, agent *http.Server) error {
	webListener, err := net.Listen("tcp", web.Addr)
	if err != nil {
		return fmt.Errorf("Web HTTP 监听 %s: %w", web.Addr, err)
	}
	defer webListener.Close()
	agentListener, err := net.Listen("tcp", agent.Addr)
	if err != nil {
		return fmt.Errorf("Agent HTTPS 监听 %s: %w", agent.Addr, err)
	}
	defer agentListener.Close()
	defer web.Close()
	defer agent.Close()

	log.Printf("Web 管理台 HTTP 监听地址：%s", webListener.Addr())
	log.Printf("Agent HTTPS 监听地址（直连或 TCP 透传）：%s", agentListener.Addr())
	results := make(chan error, 2)
	go func() { results <- fmt.Errorf("Web HTTP: %w", web.Serve(webListener)) }()
	go func() { results <- fmt.Errorf("Agent HTTPS: %w", agent.ServeTLS(agentListener, "", "")) }()
	if err := <-results; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func run(args []string, envToken string, output io.Writer) error {
	opts, err := parseOptions(args, envToken, output)
	if err != nil {
		return err
	}
	web, agent, err := newHTTPServers(opts)
	if err != nil {
		return err
	}
	return serve(web, agent)
}

func main() {
	if err := run(os.Args[1:], os.Getenv("MISAKAY_ADMIN_TOKEN"), os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
