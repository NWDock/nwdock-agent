package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestPublicProbeIPStrictUnicast(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		ipv6 bool
		ok   bool
	}{
		{"8.8.8.8", false, true},
		{" 1.1.1.1\n", false, true},
		{"2606:4700:4700::1111", true, true},
		{"2001:4860:4860::8888", true, true},
		{"8.8.8.8", true, false},
		{"2606:4700:4700::1111", false, false},
		{"::ffff:8.8.8.8", true, false},
		{"::8.8.8.8", true, false},
		{"fec0::1", true, false},
		{"2001::1", true, false},
		{"", false, false},
		{"not-an-ip", false, false},
		{"127.0.0.1", false, false},
		{"10.0.0.1", false, false},
		{"100.64.0.1", false, false},
		{"169.254.169.254", false, false},
		{"192.0.2.1", false, false},
		{"224.0.0.1", false, false},
		{"::1", true, false},
		{"::", true, false},
		{"fe80::1", true, false},
		{"fc00::1", true, false},
		{"ff02::1", true, false},
		{"2001:db8::1", true, false},
		{"64:ff9b::8.8.8.8", true, false},
	} {
		if _, ok := publicProbeIP(tc.raw, tc.ipv6); ok != tc.ok {
			t.Errorf("publicProbeIP(%q, ipv6=%v) = %v, want %v", tc.raw, tc.ipv6, ok, tc.ok)
		}
	}
}

func TestParseIPProbeSources(t *testing.T) {
	v4, err := parseIPProbeSources("AGENT_IP_PROBE_V4_URLS", "", false)
	if err != nil || fmt.Sprint(v4) != fmt.Sprint(defaultIPProbeV4URLs) {
		t.Fatalf("defaults: %v %v", v4, err)
	}
	v6, err := parseIPProbeSources("AGENT_IP_PROBE_V6_URLS", "https://[2606:4700:4700::1111]/cdn-cgi/trace, https://api6.ipify.org", true)
	if err != nil || len(v6) != 2 || !strings.HasPrefix(v6[0], "https://[2606:") {
		t.Fatalf("override: %v %v", v6, err)
	}
	for _, raw := range []string{
		"file:///etc/passwd",
		"https://user:secret@example.com",
		"https://",
		"https://example.com/#fragment",
		"https://[2606:4700:4700::1111]/",
	} {
		if _, err := parseIPProbeSources("AGENT_IP_PROBE_V4_URLS", raw, false); err == nil {
			t.Errorf("accepted invalid v4 source %q", raw)
		}
	}
	if _, err := parseIPProbeSources("AGENT_IP_PROBE_V6_URLS", "https://1.1.1.1/", true); err == nil {
		t.Fatal("accepted IPv4 literal as IPv6 source")
	}
}

func TestIPProbeStackFallbackAndBodyLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/private":
			fmt.Fprint(w, "10.0.0.1\n")
		case "/trace":
			fmt.Fprint(w, "fl=abc\nip=8.8.8.8\ncolo=xxx\n")
		case "/oversize":
			fmt.Fprint(w, strings.Repeat("x", ipProbeResponseLimit+1)+"8.8.8.8")
		case "/plain":
			fmt.Fprint(w, " 8.8.4.4\n")
		default:
			http.Error(w, "no", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	p := newIPProbeController(ipProbeSources{v4: []string{
		srv.URL + "/private", srv.URL + "/trace", srv.URL + "/plain",
	}, v6: []string{srv.URL + "/private"}})
	got, err := p.probeStack(context.Background(), false)
	if err != nil || got != "8.8.8.8" || hits.Load() != 2 {
		t.Fatalf("fallback got %q err=%v hits=%d", got, err, hits.Load())
	}
	if got, err := p.probeStack(context.Background(), true); err == nil || got != "" {
		t.Fatalf("IPv4-only sources must not produce IPv6 result: %q %v", got, err)
	}
	p.sources.v4 = []string{srv.URL + "/oversize", srv.URL + "/plain"}
	if got, err := p.probeStack(context.Background(), false); err != nil || got != "8.8.4.4" {
		t.Fatalf("1KiB limit fallback got %q err=%v", got, err)
	}
}

func TestIPProbeForcedFamilyAndNoProxy(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		wantNetwork := "tcp4"
		if ipv6 {
			wantNetwork = "tcp6"
		}
		var network string
		p := newIPProbeController(ipProbeSources{v4: []string{"http://example.com/"}, v6: []string{"http://example.com/"}})
		p.client = newIPProbeHTTPClient(func(_ context.Context, got, _ string) (net.Conn, error) {
			network = got
			return nil, errors.New("intentional dial stop")
		})
		if p.client.Transport.(*http.Transport).Proxy != nil {
			t.Fatal("probe transport must force Proxy:nil")
		}
		if _, err := p.probeStack(context.Background(), ipv6); err == nil {
			t.Fatal("dial error expected")
		}
		if network != wantNetwork {
			t.Fatalf("ipv6=%v dial network %q, want %q", ipv6, network, wantNetwork)
		}
	}
}

func TestIPProbeDesiredValidationAndHeartbeatFiltering(t *testing.T) {
	for _, tc := range []struct {
		in       *ipProbeDesired
		mode     string
		interval int
		valid    bool
	}{
		{nil, ipProbeModeOff, defaultIPProbeInterval, true},
		{&ipProbeDesired{}, ipProbeModeOff, defaultIPProbeInterval, true},
		{&ipProbeDesired{Mode: "v4", IntervalSec: 1}, ipProbeModeV4, 60, true},
		{&ipProbeDesired{Mode: "v6", IntervalSec: 999999}, ipProbeModeV6, 86400, true},
		{&ipProbeDesired{Mode: "dual"}, ipProbeModeDual, 300, true},
		{&ipProbeDesired{Mode: "both"}, "", 0, false},
	} {
		cfg, err := normalizeIPProbeConfig(tc.in)
		if (err == nil) != tc.valid {
			t.Fatalf("normalize(%+v) err=%v", tc.in, err)
		}
		if tc.valid && (cfg.mode != tc.mode || cfg.intervalSec != tc.interval) {
			t.Fatalf("normalize(%+v) = %+v", tc.in, cfg)
		}
	}
	p := newIPProbeController(ipProbeSources{})
	p.record(ipProbeResult{IPv4: "8.8.8.8", IPv6: "2606:4700:4700::1111"}, 0)
	p.config = ipProbeConfig{mode: ipProbeModeV4, intervalSec: 300}
	if v4, v6 := p.heartbeat(); v4 != "8.8.8.8" || v6 != "" {
		t.Fatalf("v4 heartbeat leaked v6: %q %q", v4, v6)
	}
	if changed := p.record(ipProbeResult{IPv4Error: "timeout"}, 0); changed || p.last.IPv4 != "8.8.8.8" {
		t.Fatalf("failed probe must retain last success: %+v", p.last)
	}
	if _, err := p.configure(&ipProbeDesired{Mode: "off"}); err != nil {
		t.Fatal(err)
	}
	if v4, v6 := p.heartbeat(); v4 != "" || v6 != "" {
		t.Fatalf("off heartbeat must be empty: %q %q", v4, v6)
	}
}

func TestIPProbePollingChangeWakeAndStop(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	var calls atomic.Int32
	p.probeFn = func(ctx context.Context, cfg ipProbeConfig) ipProbeResult {
		n := calls.Add(1)
		if cfg.v4() {
			return ipProbeResult{IPv4: fmt.Sprintf("8.8.8.%d", n)}
		}
		return ipProbeResult{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go p.run(ctx, ipProbeConfig{mode: ipProbeModeV4, intervalSec: 60}, 0, time.Millisecond, done)
	wake := p.wakeChannel()
	for i := 0; i < 2; i++ {
		select {
		case <-wake:
		case <-time.After(2 * time.Second):
			t.Fatal("IP change did not trigger wake")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("polling did not stop")
	}
	if calls.Load() < 2 {
		t.Fatal("polling did not repeat")
	}

	// off 必须等待在途探测取消退出，不能返回后仍留下外联。
	p2 := newIPProbeController(ipProbeSources{})
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	p2.probeFn = func(ctx context.Context, _ ipProbeConfig) ipProbeResult {
		once.Do(func() { close(started) })
		<-ctx.Done()
		close(release)
		return ipProbeResult{}
	}
	if _, err := p2.configure(&ipProbeDesired{Mode: "v4"}); err != nil {
		t.Fatal(err)
	}
	<-started
	stopped := make(chan struct{})
	go func() { p2.stop(); close(stopped) }()
	select {
	case <-release:
	case <-time.After(2 * time.Second):
		t.Fatal("off did not cancel in-flight probe")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("off returned before probe exited")
	}
	if v4, _ := p2.heartbeat(); v4 != "" {
		t.Fatalf("off retained public IP %q", v4)
	}
}

func TestIPProbeConfigureRejectsStaleGenerations(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	defer p.stop()
	started := []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	release := []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	var releaseOnce [3]sync.Once
	releaseProbe := func(i int) { releaseOnce[i].Do(func() { close(release[i]) }) }
	defer releaseProbe(2)
	defer releaseProbe(1)
	defer releaseProbe(0)
	var calls atomic.Int32
	p.probeFn = func(_ context.Context, _ ipProbeConfig) ipProbeResult {
		i := int(calls.Add(1)) - 1
		if i < 0 || i >= len(started) {
			return ipProbeResult{IPv4: "8.8.8.8", IPv6: "2606:4700:4700::1111"}
		}
		close(started[i])
		<-release[i]
		switch i {
		case 0:
			return ipProbeResult{IPv4: "9.9.9.9"}
		case 1:
			return ipProbeResult{IPv6: "2606:4700:4700::9999"}
		default:
			return ipProbeResult{IPv4: "8.8.8.8", IPv6: "2606:4700:4700::1111"}
		}
	}
	waitStarted := func(i int) {
		t.Helper()
		select {
		case <-started[i]:
		case <-time.After(2 * time.Second):
			t.Fatalf("probe generation %d did not start", i)
		}
	}
	startConfigure := func(mode string, generation uint64) chan error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := p.configure(&ipProbeDesired{Mode: mode})
			done <- err
		}()
		deadline := time.Now().Add(2 * time.Second)
		for {
			p.mu.Lock()
			got := p.generation
			p.mu.Unlock()
			if got >= generation {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("configure %s did not advance generation", mode)
			}
			time.Sleep(time.Millisecond)
		}
		return done
	}
	waitConfigure := func(mode string, done <-chan error) {
		t.Helper()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("configure %s did not finish", mode)
		}
	}

	if _, err := p.configure(&ipProbeDesired{Mode: "v4"}); err != nil {
		t.Fatal(err)
	}
	waitStarted(0)
	doneV6 := startConfigure("v6", 2)
	releaseProbe(0)
	waitConfigure("v6", doneV6)
	waitStarted(1)
	doneDual := startConfigure("dual", 3)
	releaseProbe(1)
	waitConfigure("dual", doneDual)
	waitStarted(2)

	// 旧 v4/v6 轮询的迟到成功值不得写入 dual 的 last，也不得残留 wake。
	p.mu.Lock()
	stale := p.last
	p.mu.Unlock()
	if stale != (ipProbeResult{}) {
		t.Fatalf("stale generation polluted last: %+v", stale)
	}
	select {
	case <-p.wakeChannel():
		t.Fatal("stale generation emitted wake")
	default:
	}
	if v4, v6 := p.heartbeat(); v4 != "" || v6 != "" {
		t.Fatalf("stale generation leaked heartbeat: %q %q", v4, v6)
	}

	releaseProbe(2)
	deadline := time.Now().Add(2 * time.Second)
	for {
		v4, v6 := p.heartbeat()
		if v4 == "8.8.8.8" && v6 == "2606:4700:4700::1111" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("current generation did not report: %q %q", v4, v6)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIPProbeRecordRejectsOldGeneration(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	p.generation = 1
	if !p.record(ipProbeResult{IPv4: "8.8.8.8"}, 1) {
		t.Fatal("current generation result rejected")
	}
	p.generation = 2
	if p.record(ipProbeResult{IPv4: "9.9.9.9"}, 1) || p.last.IPv4 != "8.8.8.8" {
		t.Fatalf("old generation changed last: %+v", p.last)
	}
}

func TestIPProbeOnDemandDoesNotMutateHeartbeat(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	p.record(ipProbeResult{IPv4: "8.8.8.8"}, 0)
	p.config = ipProbeConfig{mode: ipProbeModeV4, intervalSec: 300}
	p.probeFn = func(_ context.Context, cfg ipProbeConfig) ipProbeResult {
		if !cfg.v4() || cfg.v6() {
			t.Errorf("unexpected on-demand mode %+v", cfg)
		}
		return ipProbeResult{IPv4: "1.1.1.1"}
	}
	got := p.probeOnDemand(context.Background(), "v4")
	if got.IPv4 != "1.1.1.1" || got.IPv6 != "" {
		t.Fatalf("on-demand result %+v", got)
	}
	if v4, _ := p.heartbeat(); v4 != "8.8.8.8" {
		t.Fatalf("on-demand probe mutated heartbeat cache: %q", v4)
	}
	if got := p.probeOnDemand(context.Background(), "off"); got.IPv4Error == "" {
		t.Fatal("off on-demand probe must fail without external request")
	}
}

func TestIPProbeOnDemandSingleFlight(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseProbe := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseProbe()
	var calls atomic.Int32
	p.probeFn = func(_ context.Context, _ ipProbeConfig) ipProbeResult {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return ipProbeResult{IPv4: "8.8.8.8"}
	}
	const concurrent = 16
	results := make(chan ipProbeResult, concurrent)
	begin := make(chan struct{})
	for i := 0; i < concurrent; i++ {
		go func() {
			<-begin
			results <- p.probeOnDemand(context.Background(), "v4")
		}()
	}
	close(begin)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first on-demand probe did not start")
	}
	// 首个探测阻塞期间，其余请求必须立即拒绝且不得触发第二次外联。
	early := make([]ipProbeResult, 0, concurrent-1)
	for i := 0; i < concurrent-1; i++ {
		select {
		case result := <-results:
			early = append(early, result)
			if result.IPv4 != "" {
				t.Fatalf("probe returned before release: %+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent on-demand request did not return")
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("single-flight launched %d probes, want 1", got)
	}
	releaseProbe()
	successes := 0
	busy := 0
	for _, result := range early {
		if result.IPv4 == "8.8.8.8" {
			successes++
		}
		if result.IPv4Error == ipProbeBusyError && result.IPv6Error == ipProbeBusyError {
			busy++
		}
	}
	result := <-results
	if result.IPv4 == "8.8.8.8" {
		successes++
	}
	if successes != 1 || busy != concurrent-1 {
		t.Fatalf("successes=%d busy=%d, want 1/%d", successes, busy, concurrent-1)
	}
	// 探测结束后闸门必须释放，后续请求可正常执行。
	if result := p.probeOnDemand(context.Background(), "v4"); result.IPv4 != "8.8.8.8" {
		t.Fatalf("single-flight gate was not released: %+v", result)
	}
}

func TestIPProbeRequestResponseFrame(t *testing.T) {
	s, _, _ := dialWithPanel(t, false, func(peer *panelHandle) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := readIPProbeDesiredReq(peer, ctx); err != nil {
			t.Errorf("desired_req: %v", err)
			return
		}
		if err := peer.send(ctx, message{T: msgDesired, D: json.RawMessage(`{"generation":1,"serving":false,"ip_probe":{"mode":"off"}}`)}); err != nil {
			t.Errorf("desired: %v", err)
			return
		}
		if err := peer.send(ctx, message{T: msgIPProbeReq, D: json.RawMessage(`{"id":"probe-1","mode":"dual"}`)}); err != nil {
			t.Errorf("ip probe request: %v", err)
			return
		}
		for {
			msg, err := peer.read(ctx)
			if err != nil {
				t.Errorf("read response: %v", err)
				return
			}
			if msg.T != msgIPProbeResp {
				continue
			}
			var resp ipProbeResponse
			if err := json.Unmarshal(msg.D, &resp); err != nil {
				t.Errorf("response payload: %v", err)
				return
			}
			if resp.ID != "probe-1" || resp.IPv4 != "8.8.8.8" || resp.IPv6 != "2606:4700:4700::1111" {
				t.Errorf("response %+v", resp)
			}
			_ = peer.conn.Close(websocket.StatusNormalClosure, "done")
			return
		}
	})
	s.ipProbe.probeFn = func(_ context.Context, cfg ipProbeConfig) ipProbeResult {
		if !cfg.v4() || !cfg.v6() {
			t.Errorf("request mode %+v", cfg)
		}
		return ipProbeResult{IPv4: "8.8.8.8", IPv6: "2606:4700:4700::1111"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.serve(ctx)
}

func TestIPProbeConfigEnvironmentAndFileOverride(t *testing.T) {
	t.Setenv("AGENT_RUNTIME", "service")
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	t.Setenv("AGENT_PANEL_ENDPOINTS", "https://panel.example")
	t.Setenv("AGENT_PANEL_KEYPIN", "change-me")
	t.Setenv("AGENT_IP_PROBE_V4_URLS", "https://api4.ipify.org, https://ipv4.icanhazip.com")
	t.Setenv("AGENT_IP_PROBE_V6_URLS", "https://api6.ipify.org")
	cfg, err := LoadConfig("")
	if err != nil || len(cfg.IPProbeV4URLs) != 2 || len(cfg.IPProbeV6URLs) != 1 {
		t.Fatalf("environment sources: %+v %v", cfg, err)
	}

	t.Cleanup(ClearFileRuntime)
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.conf")
	body := "AGENT_RUNTIME=service\nAGENT_PANEL_ENDPOINTS=https://panel.example\nAGENT_PANEL_KEYPIN=change-me\nAGENT_IP_PROBE_V4_URLS=https://1.1.1.1/cdn-cgi/trace\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fileCfg, err := LoadConfigFile(path)
	if err != nil || len(fileCfg.IPProbeV4URLs) != 1 || fileCfg.IPProbeV4URLs[0] != "https://1.1.1.1/cdn-cgi/trace" {
		t.Fatalf("file sources: %+v %v", fileCfg, err)
	}
	if len(fileCfg.IPProbeV6URLs) != len(defaultIPProbeV6URLs) {
		t.Fatalf("unspecified v6 sources must use defaults: %v", fileCfg.IPProbeV6URLs)
	}
	if os.Getenv("AGENT_IP_PROBE_V4_URLS") != "" || os.Getenv("AGENT_IP_PROBE_V6_URLS") != "" {
		t.Fatal("probe source settings leaked into child environment")
	}
}

func TestIPProbeDesiredAppliedBeforeGenerationSkip(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	defer p.stop()
	p.probeFn = func(context.Context, ipProbeConfig) ipProbeResult {
		return ipProbeResult{IPv4: "8.8.8.8"}
	}
	s := &session{cfg: Config{DataDir: t.TempDir()}, ipProbe: p}
	ctx := context.Background()
	if err := s.applyDesired(ctx, json.RawMessage(`{"generation":1,"serving":false,"ip_probe":{"mode":"off"}}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.applyDesired(ctx, json.RawMessage(`{"generation":1,"serving":false,"ip_probe":{"mode":"v4","interval_sec":300}}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if v4, _ := p.heartbeat(); v4 == "8.8.8.8" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("same-generation desired did not enable IP probe")
		}
		time.Sleep(time.Millisecond)
	}
	if err := s.applyDesired(ctx, json.RawMessage(`{"generation":1,"serving":false}`)); err != nil {
		t.Fatal(err)
	}
	if v4, _ := p.heartbeat(); v4 != "" {
		t.Fatalf("missing ip_probe did not stop old-panel probe: %q", v4)
	}
}

func TestIPProbeMalformedDesiredStopsPolling(t *testing.T) {
	p := newIPProbeController(ipProbeSources{})
	defer p.stop()
	var calls atomic.Int32
	p.probeFn = func(context.Context, ipProbeConfig) ipProbeResult {
		calls.Add(1)
		return ipProbeResult{IPv4: "8.8.8.8"}
	}
	s := &session{cfg: Config{DataDir: t.TempDir()}, ipProbe: p}
	if err := s.applyDesired(context.Background(), json.RawMessage(`{"generation":1,"serving":false,"ip_probe":{"mode":"v4"}}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if v4, _ := p.heartbeat(); v4 == "8.8.8.8" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("probe did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if err := s.applyDesired(context.Background(), json.RawMessage(`{"generation":`)); err == nil {
		t.Fatal("malformed desired must return an error")
	}
	p.mu.Lock()
	mode, cancel, done, last := p.config.mode, p.cancel, p.done, p.last
	p.mu.Unlock()
	if mode != ipProbeModeOff || cancel != nil || done != nil || last != (ipProbeResult{}) {
		t.Fatalf("malformed desired did not fail closed: mode=%s cancel=%v done=%v last=%+v", mode, cancel != nil, done != nil, last)
	}
	if v4, v6 := p.heartbeat(); v4 != "" || v6 != "" {
		t.Fatalf("malformed desired retained heartbeat: %q %q", v4, v6)
	}
	select {
	case <-p.wakeChannel():
		t.Fatal("malformed desired left a stale wake")
	default:
	}
	stoppedCalls := calls.Load()
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != stoppedCalls {
		t.Fatal("probe kept running after malformed desired")
	}
}

func TestIPProbeAcceleratedHeartbeatFrame(t *testing.T) {
	s, _, _ := dialWithPanel(t, false, func(peer *panelHandle) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := readIPProbeDesiredReq(peer, ctx); err != nil {
			t.Errorf("desired_req: %v", err)
			return
		}
		if err := peer.send(ctx, message{T: msgDesired, D: json.RawMessage(`{"generation":2,"serving":false,"ip_probe":{"mode":"dual","interval_sec":300}}`)}); err != nil {
			t.Errorf("desired: %v", err)
			return
		}
		for {
			msg, err := peer.read(ctx)
			if err != nil {
				t.Errorf("heartbeat read: %v", err)
				return
			}
			if msg.T == msgStats {
				var stats struct {
					Batch string `json:"batch"`
				}
				if err := json.Unmarshal(msg.D, &stats); err != nil {
					t.Errorf("stats payload: %v", err)
					return
				}
				ack, _ := json.Marshal(map[string]string{"batch": stats.Batch})
				if err := peer.send(ctx, message{T: msgStatsAck, D: ack}); err != nil {
					t.Errorf("stats ack: %v", err)
					return
				}
				continue
			}
			if msg.T != msgHeartbeat {
				continue
			}
			var beat struct {
				IPv4 string `json:"public_ipv4"`
				IPv6 string `json:"public_ipv6"`
			}
			if err := json.Unmarshal(msg.D, &beat); err != nil {
				t.Errorf("heartbeat payload: %v", err)
				return
			}
			if beat.IPv4 != "8.8.8.8" || beat.IPv6 != "2606:4700:4700::1111" {
				t.Errorf("accelerated heartbeat %+v", beat)
			}
			_ = peer.conn.Close(websocket.StatusNormalClosure, "done")
			return
		}
	})
	s.ipProbe.probeFn = func(_ context.Context, cfg ipProbeConfig) ipProbeResult {
		if !cfg.v4() || !cfg.v6() {
			t.Errorf("heartbeat probe mode %+v", cfg)
		}
		return ipProbeResult{IPv4: "8.8.8.8", IPv6: "2606:4700:4700::1111"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.serve(ctx)
	if v4, v6 := s.ipProbe.heartbeat(); v4 != "" || v6 != "" {
		t.Fatalf("session close did not stop and clear probe: %q %q", v4, v6)
	}
}

// 全量 -race 下其它转发测试可能留下进程级累计计数；先确认 stats，再等 desired_req。
func readIPProbeDesiredReq(peer *panelHandle, ctx context.Context) (message, error) {
	for {
		msg, err := peer.read(ctx)
		if err != nil {
			return message{}, err
		}
		if msg.T == msgStats {
			var stats struct {
				Batch string `json:"batch"`
			}
			if err := json.Unmarshal(msg.D, &stats); err != nil {
				return message{}, err
			}
			ack, _ := json.Marshal(map[string]string{"batch": stats.Batch})
			if err := peer.send(ctx, message{T: msgStatsAck, D: ack}); err != nil {
				return message{}, err
			}
			continue
		}
		if msg.T == msgDesiredReq {
			return msg, nil
		}
	}
}
