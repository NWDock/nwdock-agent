package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	ipProbeModeOff  = "off"
	ipProbeModeV4   = "v4"
	ipProbeModeV6   = "v6"
	ipProbeModeDual = "dual"

	defaultIPProbeInterval = 300
	minIPProbeInterval     = 60
	maxIPProbeInterval     = 86400
	ipProbeSourceTimeout   = 5 * time.Second
	ipProbeOnDemandTimeout = 8 * time.Second
	ipProbeResponseLimit   = 1 << 10
	ipProbeBusyError       = "已有公网 IP 探测正在进行，请稍后重试"
)

var (
	defaultIPProbeV4URLs = []string{
		"https://1.1.1.1/cdn-cgi/trace",
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
	}
	defaultIPProbeV6URLs = []string{
		"https://[2606:4700:4700::1111]/cdn-cgi/trace",
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
	}
	// relay 保留段之外的 IPv6 特殊用途段同样不能当作公网 AAAA 地址。
	ipProbeReservedV6 = mustIPBlocks("::/96", "fec0::/10", "2001::/32")
)

// ipProbeDesired 对应 desired.ip_probe；缺段或 mode=off 都不得发起任何后台外联。
type ipProbeDesired struct {
	Mode        string `json:"mode"`
	IntervalSec int    `json:"interval_sec"`
}

type ipProbeConfig struct {
	mode        string
	intervalSec int
}

func (c ipProbeConfig) enabled() bool { return c.mode != ipProbeModeOff }

func (c ipProbeConfig) v4() bool { return c.mode == ipProbeModeV4 || c.mode == ipProbeModeDual }
func (c ipProbeConfig) v6() bool { return c.mode == ipProbeModeV6 || c.mode == ipProbeModeDual }

func normalizeIPProbeConfig(in *ipProbeDesired) (ipProbeConfig, error) {
	if in == nil {
		return ipProbeConfig{mode: ipProbeModeOff, intervalSec: defaultIPProbeInterval}, nil
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = ipProbeModeOff
	}
	switch mode {
	case ipProbeModeOff, ipProbeModeV4, ipProbeModeV6, ipProbeModeDual:
	default:
		return ipProbeConfig{}, errors.New("desired.ip_probe.mode must be off, v4, v6 or dual")
	}
	interval := in.IntervalSec
	if interval == 0 {
		interval = defaultIPProbeInterval
	}
	if interval < minIPProbeInterval {
		interval = minIPProbeInterval
	}
	if interval > maxIPProbeInterval {
		interval = maxIPProbeInterval
	}
	return ipProbeConfig{mode: mode, intervalSec: interval}, nil
}

// parseIPProbeSources 只接受 http(s) URL，拒绝内嵌凭据；空列表回退内置多源。
// 地址族不匹配的字面量在启动时拒绝，域名则由 tcp4/tcp6 拨号强制收窄。
func parseIPProbeSources(key, raw string, ipv6 bool) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		if ipv6 {
			return append([]string(nil), defaultIPProbeV6URLs...), nil
		}
		return append([]string(nil), defaultIPProbeV4URLs...), nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		u, err := url.Parse(strings.TrimSpace(part))
		if err != nil || u == nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("%s contains an invalid probe URL", key)
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			if ipv6 && (ip.To4() != nil || !strings.Contains(u.Hostname(), ":")) {
				return nil, fmt.Errorf("%s contains an IPv4 probe URL", key)
			}
			if !ipv6 && ip.To4() == nil {
				return nil, fmt.Errorf("%s contains an IPv6 probe URL", key)
			}
		}
		out = append(out, u.String())
	}
	return out, nil
}

type ipProbeSources struct {
	v4 []string
	v6 []string
}

type ipProbeResult struct {
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	IPv4Error string `json:"ipv4_error,omitempty"`
	IPv6Error string `json:"ipv6_error,omitempty"`
}

type ipProbeResponse struct {
	ID string `json:"id"`
	ipProbeResult
}

// ipProbeController 只属于一条通道会话：desired 驱动启停，心跳读取最近成功值。
// configureMu 串行化换代并等待旧轮询退出，确保 off 返回后没有在途外联。
type ipProbeController struct {
	sources ipProbeSources
	client  *http.Client

	configureMu sync.Mutex
	mu          sync.Mutex
	config      ipProbeConfig
	generation  uint64
	cancel      context.CancelFunc
	done        chan struct{}
	wake        chan struct{}
	last        ipProbeResult
	// onDemand 是同会话按需探测单飞闸：并发请求立即收到明确错误，不排队放大外联。
	onDemand chan struct{}

	// probeFn 仅供单测替换；生产路径走 client 的强制族、无代理多源探测。
	probeFn func(context.Context, ipProbeConfig) ipProbeResult
}

func newIPProbeController(sources ipProbeSources) *ipProbeController {
	if len(sources.v4) == 0 {
		sources.v4 = append([]string(nil), defaultIPProbeV4URLs...)
	}
	if len(sources.v6) == 0 {
		sources.v6 = append([]string(nil), defaultIPProbeV6URLs...)
	}
	p := &ipProbeController{
		sources:  sources,
		client:   newIPProbeHTTPClient(nil),
		config:   ipProbeConfig{mode: ipProbeModeOff, intervalSec: defaultIPProbeInterval},
		wake:     make(chan struct{}, 1),
		onDemand: make(chan struct{}, 1),
	}
	p.probeFn = p.probe
	return p
}

// newIPProbeHTTPClient 的拨号网络由调用方固定为 tcp4/tcp6；Proxy:nil 同时阻断
// 环境代理与 HTTP_PROXY，TLS 也走同一拨号路径，不会绕到另一地址族。
func newIPProbeHTTPClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	if dial == nil {
		dial = (&net.Dialer{Timeout: ipProbeSourceTimeout}).DialContext
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dial,
			TLSHandshakeTimeout:   ipProbeSourceTimeout,
			ResponseHeaderTimeout: ipProbeSourceTimeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func probeDialContext(network string, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		return dial(ctx, network, address)
	}
}

// publicProbeIP 复用 relay 的保留段判定，并额外要求全球单播与严格地址族；
// IPv4 映射 IPv6 不属于纯 IPv6，不能作为 AAAA 结果上报。
func publicProbeIP(raw string, ipv6 bool) (net.IP, bool) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || !ip.IsGlobalUnicast() || forwardIPBlocked(ip) {
		return nil, false
	}
	if ipv6 {
		if ip.To4() != nil || !strings.Contains(raw, ":") {
			return nil, false
		}
		for _, block := range ipProbeReservedV6 {
			if block.Contains(ip) {
				return nil, false
			}
		}
	} else if ip.To4() == nil {
		return nil, false
	}
	return ip, true
}

func parseIPProbeBody(body string, ipv6 bool) (string, error) {
	body = strings.TrimSpace(body)
	for _, line := range strings.Split(body, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			body = strings.TrimSpace(value)
			break
		}
	}
	ip, ok := publicProbeIP(body, ipv6)
	if !ok {
		return "", errors.New("响应不是合法的公网单播 IP")
	}
	return ip.String(), nil
}

func (p *ipProbeController) probeStack(ctx context.Context, ipv6 bool) (string, error) {
	sources := p.sources.v4
	network := "tcp4"
	if ipv6 {
		sources = p.sources.v6
		network = "tcp6"
	}
	client := *p.client
	transport := client.Transport.(*http.Transport).Clone()
	dial := transport.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: ipProbeSourceTimeout}).DialContext
	}
	transport.DialContext = probeDialContext(network, func(ctx context.Context, _, address string) (net.Conn, error) {
		return dial(ctx, network, address)
	})
	client.Transport = transport
	defer transport.CloseIdleConnections()

	var lastErr error
	for i, source := range sources {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		sourceCtx, cancel := context.WithTimeout(ctx, ipProbeSourceTimeout)
		req, err := http.NewRequestWithContext(sourceCtx, http.MethodGet, source, nil)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("source %d: invalid request", i+1)
			continue
		}
		req.Header.Set("User-Agent", "nwdock-agent")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("source %d: %s", i+1, sanitizeProbeErr(err))
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, ipProbeResponseLimit))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = fmt.Errorf("source %d: read response: %s", i+1, sanitizeProbeErr(readErr))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("source %d: HTTP %d", i+1, resp.StatusCode)
			continue
		}
		value, err := parseIPProbeBody(string(raw), ipv6)
		if err != nil {
			lastErr = fmt.Errorf("source %d: %w", i+1, err)
			continue
		}
		return value, nil
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的探测源")
	}
	return "", lastErr
}

// probe 双栈并行，单源 5s；按需调用另有 8s 总预算，保证面板 10s 内收齐回执。
func (p *ipProbeController) probe(ctx context.Context, cfg ipProbeConfig) ipProbeResult {
	var result ipProbeResult
	if !cfg.enabled() {
		return result
	}
	var wg sync.WaitGroup
	if cfg.v4() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, err := p.probeStack(ctx, false)
			result.IPv4 = value
			if err != nil {
				result.IPv4Error = sanitizeProbeErr(err)
			}
		}()
	}
	if cfg.v6() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, err := p.probeStack(ctx, true)
			result.IPv6 = value
			if err != nil {
				result.IPv6Error = sanitizeProbeErr(err)
			}
		}()
	}
	wg.Wait()
	return result
}

func (p *ipProbeController) probeOnDemand(ctx context.Context, mode string) ipProbeResult {
	cfg, err := normalizeIPProbeConfig(&ipProbeDesired{Mode: mode})
	if err != nil || !cfg.enabled() {
		return ipProbeResult{IPv4Error: "探测模式无效", IPv6Error: "探测模式无效"}
	}
	select {
	case p.onDemand <- struct{}{}:
		defer func() { <-p.onDemand }()
	default:
		return ipProbeResult{IPv4Error: ipProbeBusyError, IPv6Error: ipProbeBusyError}
	}
	ctx, cancel := context.WithTimeout(ctx, ipProbeOnDemandTimeout)
	defer cancel()
	return p.probeFn(ctx, cfg)
}

// configure 返回探测配置是否变化；无变化不重启轮询，避免每帧 desired 重置周期。
func (p *ipProbeController) configure(in *ipProbeDesired) (bool, error) {
	cfg, err := normalizeIPProbeConfig(in)
	if err != nil {
		return false, err
	}
	p.configureMu.Lock()
	defer p.configureMu.Unlock()
	p.mu.Lock()
	if p.config == cfg {
		p.mu.Unlock()
		return false, nil
	}
	oldCancel, oldDone := p.cancel, p.done
	p.cancel, p.done = nil, nil
	p.generation++
	if !cfg.enabled() {
		p.last = ipProbeResult{}
	} else {
		// 被关闭栈的成功值不跨禁用期保留，重新启用后必须由新一轮探测填充。
		if !cfg.v4() {
			p.last.IPv4 = ""
		}
		if !cfg.v6() {
			p.last.IPv6 = ""
		}
	}
	p.config = cfg
	p.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
		<-oldDone
	}
	// 通道对象保持稳定：主循环 select 可能仍持有旧 wake 引用，换代时只清掉陈旧信号。
	select {
	case <-p.wake:
	default:
	}
	if !cfg.enabled() {
		return true, nil
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.mu.Lock()
	p.cancel, p.done = cancel, done
	generation := p.generation
	p.mu.Unlock()
	go p.run(runCtx, cfg, generation, time.Duration(cfg.intervalSec)*time.Second, done)
	return true, nil
}

func (p *ipProbeController) stop() {
	_, _ = p.configure(&ipProbeDesired{Mode: ipProbeModeOff})
}

func (p *ipProbeController) run(ctx context.Context, cfg ipProbeConfig, generation uint64, interval time.Duration, done chan struct{}) {
	defer close(done)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		result := p.probeFn(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		changed := p.record(result, generation)
		if changed {
			p.mu.Lock()
			wake := p.wake
			p.mu.Unlock()
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		timer.Reset(interval)
	}
}

// record 只接受当前世代轮询的成功结果；旧轮询取消后的迟到返回值既不能写
// last，也不能发 wake。失败保留上次成功值，返回值表示是否需要加速心跳。
func (p *ipProbeController) record(result ipProbeResult, generation uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.generation != generation {
		return false
	}
	changed := false
	if result.IPv4 != "" && p.last.IPv4 != result.IPv4 {
		p.last.IPv4 = result.IPv4
		changed = true
	}
	if result.IPv6 != "" && p.last.IPv6 != result.IPv6 {
		p.last.IPv6 = result.IPv6
		changed = true
	}
	return changed
}

func (p *ipProbeController) heartbeat() (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var v4, v6 string
	if p.config.v4() {
		v4 = p.last.IPv4
	}
	if p.config.v6() {
		v6 = p.last.IPv6
	}
	return v4, v6
}

func (p *ipProbeController) wakeChannel() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wake
}

// desired 的 worker 可能比 serve 主循环先退出；stop 与 configure 由同一生命周期锁收束。
func (s *session) applyIPProbeDesired(in *ipProbeDesired) error {
	if s.ipProbe == nil {
		return nil
	}
	if _, err := s.ipProbe.configure(in); err != nil {
		// 非法 desired  fail-closed：不保留上一份仍在后台外联的探测配置。
		_, _ = s.ipProbe.configure(&ipProbeDesired{Mode: ipProbeModeOff})
		return err
	}
	return nil
}

func (s *session) handleIPProbeReq(ctx context.Context, raw json.RawMessage) {
	var req struct {
		ID   string `json:"id"`
		Mode string `json:"mode"`
	}
	resp := ipProbeResponse{}
	if err := json.Unmarshal(raw, &req); err != nil || req.ID == "" {
		return
	}
	resp.ID = req.ID
	if s.ipProbe == nil {
		resp.IPv4Error = "IP 探测不可用"
		resp.IPv6Error = resp.IPv4Error
	} else {
		// 按需探测只回显，不改后台缓存、不触发心跳，更不直接修改面板数据库。
		result := s.ipProbe.probeOnDemand(ctx, req.Mode)
		resp.IPv4, resp.IPv6 = result.IPv4, result.IPv6
		resp.IPv4Error, resp.IPv6Error = result.IPv4Error, result.IPv6Error
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return
	}
	if err := s.send(ctx, message{T: msgIPProbeResp, D: body}); err != nil {
		logf(levelWarning, "%s", err.Error())
	}
}
