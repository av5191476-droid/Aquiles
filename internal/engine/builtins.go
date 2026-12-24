package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/traffic"
)

// RegisterBuiltins installs Aquiles' default, non-destructive reconnaissance
// tools. All of them are read-only probes: they observe a target's exposed
// surface, never alter it. Anything intrusive belongs in an operator-reviewed
// plugin, not here.
func RegisterBuiltins(r *Registry) {
	r.Register(portScanTool())
	r.Register(httpProbeTool())
	r.Register(tlsInspectTool())
}

// portScanTool performs a TCP connect scan over a small, common port set.
func portScanTool() *Tool {
	commonPorts := []int{21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443}
	return &Tool{
		Name:        "port-scan",
		Description: "TCP connect scan of common ports on an authorized host",
		Run: func(ctx context.Context, tc ToolContext) (ToolResult, error) {
			host := tc.Target
			if p, ok := tc.Params["ports"]; ok {
				commonPorts = parsePorts(p, commonPorts)
			}
			var res ToolResult
			open := 0
			for _, port := range commonPorts {
				select {
				case <-ctx.Done():
					return res, ctx.Err()
				default:
				}
				start := time.Now()
				var up bool
				err := guardedDial(tc, host, port, false, func() error {
					d := net.Dialer{Timeout: 1500 * time.Millisecond}
					conn, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
					if derr == nil {
						up = true
						_ = conn.Close()
					}
					return nil // a closed port is not a tool error
				})
				if err != nil {
					// scope denial or similar: record and skip this port
					continue
				}
				tc.Recorder.Record(&traffic.Exchange{
					TaskID: tc.TaskID, Target: fmt.Sprintf("%s:%d", host, port),
					Protocol: "tcp", Request: "connect", Latency: time.Since(start),
					Response: boolResp(up),
				})
				if up {
					open++
					svc := &assets.Asset{
						Kind: assets.KindService, Value: fmt.Sprintf("%s:%d", host, port),
						Host: host, Port: port,
						Attributes: map[string]string{"state": "open", "proto": "tcp"},
					}
					stored, _ := tc.DB.Assets().Upsert(svc)
					res.Assets = append(res.Assets, stored)
					res.Frontier = append(res.Frontier, assets.FrontierItem{
						AssetID: stored.ID, Reason: "open service needs identification",
						Weight: 5, Tool: nextToolForPort(port),
					})
				}
			}
			res.Summary = fmt.Sprintf("scanned %d ports on %s, %d open", len(commonPorts), host, open)
			return res, nil
		},
	}
}

// httpProbeTool fetches a URL and records headers/status as evidence.
func httpProbeTool() *Tool {
	return &Tool{
		Name:        "http-probe",
		Description: "Fetch an authorized HTTP(S) endpoint and record response metadata",
		Run: func(ctx context.Context, tc ToolContext) (ToolResult, error) {
			target := tc.Target
			scheme := tc.Params["scheme"]
			if scheme == "" {
				scheme = "http"
			}
			host, port := splitHostPort(target, defaultPort(scheme))
			url := fmt.Sprintf("%s://%s", scheme, target)
			if !strings.Contains(target, ":") {
				url = fmt.Sprintf("%s://%s", scheme, host)
			}

			var res ToolResult
			err := guardedDial(tc, host, port, false, func() error {
				client := &http.Client{
					Timeout: 8 * time.Second,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
				start := time.Now()
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				req.Header.Set("User-Agent", "Aquiles/1.0 (+authorized-security-test)")
				resp, derr := client.Do(req)
				if derr != nil {
					return derr
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				meta := headerSummary(resp.Header)
				tc.Recorder.Record(&traffic.Exchange{
					TaskID: tc.TaskID, Target: host, Protocol: "http",
					Request: "GET " + url, Status: resp.StatusCode,
					Response: meta + "\n\n" + string(body), Latency: time.Since(start),
					Meta: map[string]string{"server": resp.Header.Get("Server")},
				})
				a := &assets.Asset{
					Kind: assets.KindURL, Value: url, Host: host, Port: port,
					Attributes: map[string]string{
						"status": strconv.Itoa(resp.StatusCode),
						"server": resp.Header.Get("Server"),
					},
				}
				stored, _ := tc.DB.Assets().Upsert(a)
				res.Assets = append(res.Assets, stored)
				if srv := resp.Header.Get("Server"); srv != "" {
					res.Findings = append(res.Findings, &assets.Finding{
						AssetID: stored.ID, Title: "Server banner disclosed",
						Severity: assets.SevInfo, Tool: "http-probe",
						Evidence: "Server: " + srv,
					})
				}
				res.Summary = fmt.Sprintf("%s -> %d", url, resp.StatusCode)
				return nil
			})
			if err != nil {
				return res, err
			}
			return res, nil
		},
	}
}

// tlsInspectTool reads the certificate chain of a TLS service.
func tlsInspectTool() *Tool {
	return &Tool{
		Name:        "tls-inspect",
		Description: "Inspect the TLS certificate of an authorized service",
		Run: func(ctx context.Context, tc ToolContext) (ToolResult, error) {
			host, port := splitHostPort(tc.Target, 443)
			var res ToolResult
			err := guardedDial(tc, host, port, false, func() error {
				d := &net.Dialer{Timeout: 5 * time.Second}
				conn, derr := tls.DialWithDialer(d, "tcp",
					net.JoinHostPort(host, strconv.Itoa(port)),
					&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // inspection only
				if derr != nil {
					return derr
				}
				defer conn.Close()
				state := conn.ConnectionState()
				if len(state.PeerCertificates) == 0 {
					return fmt.Errorf("no peer certificate")
				}
				leaf := state.PeerCertificates[0]
				ev := fmt.Sprintf("subject=%s issuer=%s notAfter=%s",
					leaf.Subject, leaf.Issuer, leaf.NotAfter.Format(time.RFC3339))
				tc.Recorder.Record(&traffic.Exchange{
					TaskID: tc.TaskID, Target: fmt.Sprintf("%s:%d", host, port),
					Protocol: "tcp", Request: "tls-handshake", Response: ev,
				})
				a := &assets.Asset{
					Kind: assets.KindService, Value: fmt.Sprintf("%s:%d", host, port),
					Host: host, Port: port,
					Attributes: map[string]string{"tls": "yes", "cn": leaf.Subject.CommonName},
				}
				stored, _ := tc.DB.Assets().Upsert(a)
				res.Assets = append(res.Assets, stored)
				if time.Now().After(leaf.NotAfter) {
					res.Findings = append(res.Findings, &assets.Finding{
						AssetID: stored.ID, Title: "Expired TLS certificate",
						Severity: assets.SevMedium, Tool: "tls-inspect", Evidence: ev,
					})
				}
				res.Summary = "tls cert: " + leaf.Subject.CommonName
				return nil
			})
			return res, err
		},
	}
}

// --- helpers ---

func boolResp(up bool) string {
	if up {
		return "open"
	}
	return "closed"
}

func nextToolForPort(port int) string {
	switch port {
	case 80, 8080:
		return "http-probe"
	case 443, 8443:
		return "tls-inspect"
	default:
		return ""
	}
}

func parsePorts(s string, fallback []int) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

func splitHostPort(target string, def int) (string, int) {
	if h, p, err := net.SplitHostPort(target); err == nil {
		if n, e := strconv.Atoi(p); e == nil {
			return h, n
		}
		return h, def
	}
	return target, def
}

func defaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

func headerSummary(h http.Header) string {
	var b strings.Builder
	for _, k := range []string{"Server", "X-Powered-By", "Content-Type", "Location"} {
		if v := h.Get(k); v != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	return strings.TrimSpace(b.String())
}
