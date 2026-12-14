package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type CandidateInput struct {
	Domain   string   `json:"domain"`
	Category string   `json:"category"`
	Sources  []string `json:"sources"`
}

type VerifiedRecord struct {
	Domain            string            `json:"domain"`
	IP                string            `json:"ip"`
	IPv4              []string          `json:"ipv4,omitempty"`
	IPv6              []string          `json:"ipv6,omitempty"`
	CNAME             string            `json:"cname,omitempty"`
	Category          string            `json:"category"`
	Sources           []string          `json:"sources,omitempty"`
	TLSVersion        string            `json:"tls_version"`
	ALPN              string            `json:"alpn"`
	KeyExchange       string            `json:"key_exchange"`
	CipherSuite       string            `json:"cipher_suite"`
	OCSPStapling      bool              `json:"ocsp_stapling"`
	HTTP3             bool              `json:"http3"`
	HTTPStatus        int               `json:"http_status"`
	ServerHeader      string            `json:"server_header,omitempty"`
	AltSvc            string            `json:"alt_svc,omitempty"`
	CDNHeaders        map[string]string `json:"cdn_headers,omitempty"`
	CertIssuer        string            `json:"cert_issuer,omitempty"`
	CertNotAfter      string            `json:"cert_not_after"`
	HelloRetryRequest bool              `json:"hello_retry_request"`
	ECHAccepted       bool              `json:"ech_accepted"`
	TCPRTTMs          float64           `json:"tcp_rtt_ms"`
	RTTMs             float64           `json:"rtt_ms"`
	StabilityProbes   int               `json:"stability_probes"`
	CheckedAt         string            `json:"checked_at"`
}

var interestingHeaderKeys = []string{
	"cf-ray",
	"cf-cache-status",
	"x-amz-cf-id",
	"x-amz-cf-pop",
	"via",
	"x-served-by",
	"x-fastly-request-id",
	"x-akamai-transformed",
	"akamai-grn",
	"x-akamai-request-id",
	"x-cache",
	"x-azure-ref",
	"x-fd-int-roxy-purgeid",
	"x-vercel-id",
	"x-nf-request-id",
	"x-sucuri-id",
	"x-iinfo",
	"cdn-pullzone",
	"x-cdn",
	"fly-request-id",
	"x-github-request-id",
	"x-shopid",
	"x-envoy-upstream-service-time",
}

var cgnatNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

var benchNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("198.18.0.0/15")
	return n
}()

var v6Resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 1500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "udp", "1.1.1.1:53")
		if err != nil {
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		}
		return conn, nil
	},
}

func isValidPublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if cgnatNet.Contains(ip4) || benchNet.Contains(ip4) {
			return false
		}
	}
	return true
}

func roundMs(d time.Duration) float64 {
	return float64(int64(float64(d.Microseconds())/10.0+0.5)) / 100.0
}

func probeQUIC(ip string, timeout time.Duration) bool {
	addr := net.JoinHostPort(ip, "443")
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], 0x0a0a0a0a) // Grease version triggers Version Negotiation
	pkt[5] = 8
	_, _ = rand.Read(pkt[6:14])
	pkt[14] = 8
	_, _ = rand.Read(pkt[15:23])

	if _, err := conn.Write(pkt); err != nil {
		return false
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n < 7 {
		return false
	}
	if (buf[0]&0x80) != 0 && binary.BigEndian.Uint32(buf[1:5]) == 0 {
		dcidLen := int(buf[5])
		idx := 6 + dcidLen
		if idx < n {
			scidLen := int(buf[idx])
			idx += 1 + scidLen
			for idx+4 <= n {
				v := binary.BigEndian.Uint32(buf[idx : idx+4])
				if v == 0x00000001 || v == 0x6b3343cf {
					return true
				}
				idx += 4
			}
		}
	}
	return false
}

func tlsHandshakeCheck(
	dialer *net.Dialer,
	domain string,
	targetIP string,
	timeout time.Duration,
	keepConn bool,
	synTick <-chan time.Time,
) (*tls.Conn, tls.ConnectionState, time.Duration, time.Duration, error) {
	if synTick != nil {
		<-synTick
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	t0 := time.Now()
	tcpConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		return nil, tls.ConnectionState{}, 0, 0, err
	}
	tcpDur := time.Since(t0)

	tlsConf := &tls.Config{
		ServerName:         domain,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: false,
	}
	tlsConn := tls.Client(tcpConn, tlsConf)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tcpConn.Close()
		return nil, tls.ConnectionState{}, tcpDur, 0, err
	}
	totalDur := time.Since(t0)
	cs := tlsConn.ConnectionState()

	if !cs.HandshakeComplete ||
		cs.Version != tls.VersionTLS13 ||
		cs.CurveID != tls.X25519 ||
		cs.NegotiatedProtocol != "h2" ||
		len(cs.VerifiedChains) == 0 ||
		len(cs.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, fmt.Errorf("criteria_mismatch")
	}

	leaf := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, fmt.Errorf("cert_expired")
	}
	if len(leaf.DNSNames) == 0 {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, fmt.Errorf("no_san")
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, fmt.Errorf("san_mismatch")
	}
	if len(cs.PeerCertificates) == 1 && leaf.Subject.String() == leaf.Issuer.String() {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, fmt.Errorf("self_signed")
	}

	if !keepConn {
		_ = tlsConn.Close()
		return nil, cs, tcpDur, totalDur, nil
	}
	return tlsConn, cs, tcpDur, totalDur, nil
}

func probeDomain(
	item CandidateInput,
	dialer *net.Dialer,
	dnsTimeout time.Duration,
	tlsTimeout time.Duration,
	httpTimeout time.Duration,
	quicTimeout time.Duration,
	skipHTTP bool,
	skipQUIC bool,
	doubleCheck bool,
	synTick <-chan time.Time,
) (*VerifiedRecord, string) {
	// 1. DNS Lookup (IPv4 + IPv6)
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), dnsTimeout)
	ips, err := net.DefaultResolver.LookupIP(dnsCtx, "ip", item.Domain)
	dnsCancel()
	if err != nil || len(ips) == 0 {
		return nil, "dns_fail"
	}

	var ipv4s, ipv6s []string
	seenV4 := make(map[string]struct{})
	seenV6 := make(map[string]struct{})
	for _, ip := range ips {
		if !isValidPublicIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seenV4[s]; !ok {
				seenV4[s] = struct{}{}
				ipv4s = append(ipv4s, s)
			}
		} else {
			s := ip.String()
			if _, ok := seenV6[s]; !ok {
				seenV6[s] = struct{}{}
				ipv6s = append(ipv6s, s)
			}
		}
	}
	sort.Strings(ipv4s)
	sort.Strings(ipv6s)

	targetIP := ""
	if len(ipv4s) > 0 {
		targetIP = ipv4s[0]
	} else if len(ipv6s) > 0 {
		targetIP = ipv6s[0]
	}
	if targetIP == "" {
		return nil, "non_public_ip"
	}

	// 2. Primary Reality TLS 1.3 + X25519 + ALPN h2 + X.509 SAN Audit
	tlsConn, cs, tcpDur, totalDur, err := tlsHandshakeCheck(dialer, item.Domain, targetIP, tlsTimeout, !skipHTTP, synTick)
	if err != nil {
		if strings.Contains(err.Error(), "criteria_mismatch") ||
			strings.Contains(err.Error(), "cert_") ||
			strings.Contains(err.Error(), "san") ||
			strings.Contains(err.Error(), "self_signed") {
			return nil, err.Error()
		}
		return nil, "tls_fail"
	}

	// 3. HTTP/2 HEAD / check (clean handshake stability + CDN/Alt-Svc headers)
	httpStatus := 0
	serverHdr := ""
	altSvc := ""
	cdnHeaders := make(map[string]string)

	if !skipHTTP && tlsConn != nil {
		var protos http.Protocols
		protos.SetHTTP2(true)
		used := false
		tr := &http.Transport{
			Protocols:         &protos,
			DisableKeepAlives: true,
			DialTLSContext: func(c context.Context, network, addr string) (net.Conn, error) {
				if used {
					return nil, fmt.Errorf("single_use_conn")
				}
				used = true
				return tlsConn, nil
			},
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   httpTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		hCtx, hCancel := context.WithTimeout(context.Background(), httpTimeout)
		req, _ := http.NewRequestWithContext(hCtx, "GET", "https://"+item.Domain+"/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Range", "bytes=0-0")
		resp, hErr := client.Do(req)
		hCancel()
		if hErr != nil {
			_ = tlsConn.Close()
			return nil, "h2_fail"
		}
		httpStatus = resp.StatusCode
		serverHdr = resp.Header.Get("Server")
		altSvc = resp.Header.Get("Alt-Svc")
		for _, k := range interestingHeaderKeys {
			if val := resp.Header.Get(k); val != "" {
				cdnHeaders[k] = val
			}
		}
		_ = resp.Body.Close()
	}

	// 4. Optional 2nd stability probe (confirms repeatable ServerHello and measures warm RTT)
	stabilityProbes := 1
	bestTCP := tcpDur
	bestTotal := totalDur
	if doubleCheck {
		_, _, tcpDur2, totalDur2, err2 := tlsHandshakeCheck(dialer, item.Domain, targetIP, tlsTimeout, false, synTick)
		if err2 != nil {
			return nil, "stability_fail"
		}
		stabilityProbes = 2
		if tcpDur2 < bestTCP {
			bestTCP = tcpDur2
		}
		if totalDur2 < bestTotal {
			bestTotal = totalDur2
		}
	}

	// 5. HTTP/3 (QUIC) detection via Alt-Svc or UDP probe
	http3 := false
	altLower := strings.ToLower(altSvc)
	if strings.Contains(altLower, "h3=") || strings.Contains(altLower, "h3-") {
		http3 = true
	} else if !skipQUIC {
		http3 = probeQUIC(targetIP, quicTimeout)
	}

	// 6. Enrich CNAME & IPv6 (AAAA) only for verified domains
	cnameCtx, cnameCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	cname := ""
	if cnameRaw, cnameErr := net.DefaultResolver.LookupCNAME(cnameCtx, item.Domain); cnameErr == nil {
		cleaned := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cnameRaw)), ".")
		if cleaned != "" && cleaned != item.Domain {
			cname = cleaned
		}
	}
	cnameCancel()

	if len(ipv6s) == 0 {
		v6Ctx, v6Cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		if v6ips, v6err := v6Resolver.LookupIP(v6Ctx, "ip6", item.Domain); v6err == nil {
			for _, ip := range v6ips {
				if ip.To4() == nil && isValidPublicIP(ip) {
					s := ip.String()
					if _, ok := seenV6[s]; !ok {
						seenV6[s] = struct{}{}
						ipv6s = append(ipv6s, s)
					}
				}
			}
			sort.Strings(ipv6s)
		}
		v6Cancel()
	}

	leaf := cs.PeerCertificates[0]
	issuer := ""
	if len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	} else {
		issuer = leaf.Issuer.CommonName
	}

	rec := &VerifiedRecord{
		Domain:            item.Domain,
		IP:                targetIP,
		IPv4:              ipv4s,
		IPv6:              ipv6s,
		CNAME:             cname,
		Category:          item.Category,
		Sources:           item.Sources,
		TLSVersion:        "TLSv1.3",
		ALPN:              cs.NegotiatedProtocol,
		KeyExchange:       "X25519",
		CipherSuite:       tls.CipherSuiteName(cs.CipherSuite),
		OCSPStapling:      len(cs.OCSPResponse) > 0,
		HTTP3:             http3,
		HTTPStatus:        httpStatus,
		ServerHeader:      serverHdr,
		AltSvc:            altSvc,
		CDNHeaders:        cdnHeaders,
		CertIssuer:        issuer,
		CertNotAfter:      leaf.NotAfter.UTC().Format(time.RFC3339),
		HelloRetryRequest: cs.HelloRetryRequest,
		ECHAccepted:       cs.ECHAccepted,
		TCPRTTMs:          roundMs(bestTCP),
		RTTMs:             roundMs(bestTotal),
		StabilityProbes:   stabilityProbes,
		CheckedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	return rec, "ok"
}

func loadInputs(path string) ([]CandidateInput, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var items []CandidateInput
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var item CandidateInput
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &item); err != nil {
				continue
			}
		} else {
			item = CandidateInput{Domain: strings.ToLower(line), Category: "general_web"}
		}
		item.Domain = strings.ToLower(strings.TrimSpace(item.Domain))
		if item.Domain == "" {
			continue
		}
		if _, ok := seen[item.Domain]; ok {
			continue
		}
		seen[item.Domain] = struct{}{}
		if item.Category == "" {
			item.Category = "general_web"
		}
		items = append(items, item)
	}
	return items, sc.Err()
}

func main() {
	log.SetOutput(io.Discard)
	inputPath := flag.String("input", "", "Path to candidates.jsonl or plain domain list")
	outputPath := flag.String("output", "", "Path to write verified JSONL results")
	concurrency := flag.Int("concurrency", 48, "Concurrent worker goroutines")
	synRate := flag.Int("syn-rate", 35, "Max outbound TCP SYN connections per second (0 = unlimited)")
	timeout := flag.Duration("timeout", 3000*time.Millisecond, "TCP+TLS handshake timeout")
	dnsTimeout := flag.Duration("dns-timeout", 2000*time.Millisecond, "DNS lookup timeout")
	httpTimeout := flag.Duration("http-timeout", 2200*time.Millisecond, "HTTP/2 request timeout")
	quicTimeout := flag.Duration("quic-timeout", 220*time.Millisecond, "UDP QUIC probe timeout")
	skipHTTP := flag.Bool("skip-http", false, "Skip HTTP/2 check")
	skipQUIC := flag.Bool("skip-quic", false, "Skip UDP QUIC HTTP/3 check")
	doubleCheck := flag.Bool("double-check", false, "Run 2nd TLS probe on passing domains for stability verification")
	flag.Parse()

	if *inputPath == "" || *outputPath == "" {
		fmt.Fprintln(os.Stderr, "Usage: scanner -input <candidates.jsonl|txt> -output <verified.jsonl>")
		os.Exit(2)
	}

	items, err := loadInputs(*inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read input: %v\n", err)
		os.Exit(1)
	}

	outFile, err := os.Create(*outputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create output: %v\n", err)
		os.Exit(1)
	}
	defer outFile.Close()
	outWriter := bufio.NewWriterSize(outFile, 256*1024)

	total := len(items)
	jobs := make(chan CandidateInput, total)
	for _, it := range items {
		jobs <- it
	}
	close(jobs)

	var synTick <-chan time.Time
	if *synRate > 0 {
		interval := time.Second / time.Duration(*synRate)
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		synTick = ticker.C
	}

	var processed, okCount, dnsFail, tlsFail, criteriaFail, h2Fail, stabilityFail atomic.Int64
	var writeMu sync.Mutex
	var wg sync.WaitGroup
	startTime := time.Now()

	for w := 0; w < *concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: *timeout}
			for it := range jobs {
				rec, status := probeDomain(
					it,
					dialer,
					*dnsTimeout,
					*timeout,
					*httpTimeout,
					*quicTimeout,
					*skipHTTP,
					*skipQUIC,
					*doubleCheck,
					synTick,
				)
				switch status {
				case "ok":
					b, _ := json.Marshal(rec)
					writeMu.Lock()
					_, _ = outWriter.Write(b)
					_ = outWriter.WriteByte('\n')
					writeMu.Unlock()
					okCount.Add(1)
				case "dns_fail", "non_public_ip":
					dnsFail.Add(1)
				case "tls_fail":
					tlsFail.Add(1)
				case "h2_fail":
					h2Fail.Add(1)
				case "stability_fail":
					stabilityFail.Add(1)
				default:
					criteriaFail.Add(1)
				}

				done := processed.Add(1)
				if done%2000 == 0 || int(done) == total {
					elapsed := time.Since(startTime).Seconds()
					rate := float64(done) / elapsed
					fmt.Fprintf(
						os.Stderr,
						"[scanner] %d/%d (%.1f%%) | verified=%d dns_fail=%d tls_fail=%d criteria=%d h2_fail=%d stab_fail=%d | %.1f dom/s\n",
						done, total, 100.0*float64(done)/float64(total),
						okCount.Load(), dnsFail.Load(), tlsFail.Load(),
						criteriaFail.Load(), h2Fail.Load(), stabilityFail.Load(), rate,
					)
				}
			}
		}()
	}

	wg.Wait()
	_ = outWriter.Flush()
	fmt.Fprintf(
		os.Stderr,
		"[scanner] DONE in %v | total=%d verified=%d dns_fail=%d tls_fail=%d criteria_mismatch=%d h2_fail=%d stability_fail=%d\n",
		time.Since(startTime).Round(time.Millisecond),
		total, okCount.Load(), dnsFail.Load(), tlsFail.Load(), criteriaFail.Load(), h2Fail.Load(), stabilityFail.Load(),
	)
}
