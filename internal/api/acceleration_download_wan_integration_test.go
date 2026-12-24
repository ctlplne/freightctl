//go:build integration && wanbench && (linux || darwin)

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
)

// The download benchmark runs the same world as the upload one, but the
// bytes flow from the listener to the client, so the shaped link is the
// relay's egress toward the client: delay, random loss, a rate limit and a
// bounded queue apply to every packet the relay sends the client (download
// data, probe answers and a stock iperf3 reverse flow alike), while the
// relay's own leg to the listener stays unshaped.
func TestAcceleratedDownloadWANBenchmarkLossLatencyAndCompetingTraffic(t *testing.T) {
	e := startWAN(t)
	ctx, exe := e.ctx, e.exe
	relayExe := func(args ...string) (string, error) {
		return wanDocker(ctx, append([]string{"exec", e.relay}, args...)...)
	}
	stored, _, err := e.s.Accept(ctx, e.scope, "wan-download-"+e.id, int64(len(e.payload)), e.digest, bytes.NewReader(e.payload))
	if err != nil || stored.SHA256 != e.digest {
		t.Fatal("store payload", err)
	}
	fileID := stored.ID
	// netem must see real packets, not offload batches. A prio qdisc sends
	// only packets for the client through the netem band.
	for _, args := range [][]string{
		{"ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off"},
		{"tc", "qdisc", "replace", "dev", "eth0", "root", "handle", "1:", "prio"},
		{"tc", "filter", "add", "dev", "eth0", "parent", "1:", "protocol", "ip", "prio", "1", "u32", "match", "ip", "dst", e.clientIP + "/32", "flowid", "1:3"},
		{"iperf3", "-s", "-D"},
	} {
		if out, err := relayExe(args...); err != nil {
			t.Fatal(args, out, err)
		}
	}
	shape := func(l wanLink) {
		t.Helper()
		args := []string{"tc", "qdisc", "replace", "dev", "eth0", "parent", "1:3", "handle", "30:", "netem", "delay", fmt.Sprintf("%dms", l.DelayMillis)}
		if l.LossPercent > 0 {
			args = append(args, "loss", fmt.Sprintf("%g%%", l.LossPercent))
		}
		args = append(args, "rate", fmt.Sprintf("%dmbit", l.RateMbit), "limit", strconv.Itoa(l.Limit))
		if out, err := relayExe(args...); err != nil {
			t.Fatal(out, err)
		}
	}
	report := wanReport{Host: runtime.GOOS + "/" + runtime.GOARCH, PayloadBytes: wanPayload, PayloadSHA256: e.digest, SegmentBytes: 4 << 20}
	defer func() {
		encoded, _ := json.MarshalIndent(report, "", "  ")
		if path := os.Getenv("FREIGHTCTL_WAN_EVIDENCE"); path != "" {
			_ = os.WriteFile(path, append(encoded, '\n'), 0o600)
		}
		for _, v := range report.Verdicts {
			t.Log(v)
		}
		for _, r := range report.Runs {
			t.Logf("%-22s %-34s %6.1f Mbit/s %6.1f s peak lanes %d mean %.1f base %.0f ms max queue %.0f ms competitor %.1f", r.Scenario, r.Sender, r.Mbit, r.Seconds, r.PeakLanes, r.MeanLanes, r.BaseRTT, r.MaxQueue, r.Competitor)
			if len(r.Timeline) > 0 {
				var b strings.Builder
				for _, x := range r.Timeline {
					fmt.Fprintf(&b, " %d:%s:%.0fms/%.0fq/%.1fM", x.Lanes, x.Decision, x.RTTMillis, x.QueueMillis, x.Goodput/1e6)
				}
				t.Logf("  timeline%s", b.String())
			}
		}
	}()
	only := os.Getenv("FREIGHTCTL_WAN_ONLY")
	want := func(name string) bool { return only == "" || strings.Contains(","+only+",", ","+name+",") }
	report.DockerKernel, _ = wanDocker(ctx, "info", "-f", "{{.KernelVersion}}")
	report.Congestion, _ = relayExe("sysctl", "-n", "net.ipv4.tcp_congestion_control")
	report.Packages, _ = exe("sh", "-c", "apk info -v 2>/dev/null | grep -E '^(iperf3|curl|iproute2|ethtool|socat)-[0-9]' | sort | tr '\\n' ' '")

	url := fmt.Sprintf("https://freightctl.test:%d", e.port)
	digestOf := func(path string) string {
		t.Helper()
		out, err := exe("sha256sum", path)
		if f := strings.Fields(out); err == nil && len(f) == 2 {
			return f[0]
		}
		t.Fatal("sha256sum", out, err)
		return ""
	}
	runs := 0
	receive := func(scenario string, l wanLink, lanes int) wanRun {
		t.Helper()
		runs++
		out := fmt.Sprintf("/tmp/download-%d.bin", runs)
		raw, err := exe("/work/freightctl", "accelerated-download", "--url", url, "--tenant", e.scope.Tenant, "--partner", e.scope.Partner,
			"--token-file", "/work/token", "--ca-file", "/work/ca.pem", "--file", fileID, "--out", out,
			"--max-lanes", strconv.Itoa(lanes), "--segment-size", strconv.Itoa(4<<20), "--timeout", "15m")
		var r accel.ReceiveResult
		if json.Unmarshal([]byte(raw[:max(0, strings.LastIndex(raw, "}")+1)]), &r) != nil || err != nil || r.Result != "verified" {
			t.Fatalf("%s: freightctl receiver did not verify its file: %v %s", scenario, err, raw)
		}
		got := digestOf(out)
		exe("rm", "-f", out)
		sender := "freightctl-accelerated-download"
		if lanes == 1 {
			sender = "freightctl-one-lane-download"
		}
		return wanRun{Scenario: scenario, Sender: sender, Link: l, CPUs: "2", Seconds: r.Seconds, Mbit: r.Goodput / 1e6, PeakLanes: r.PeakLanes, MeanLanes: r.MeanLanes,
			BaseRTT: r.BaseMillis, MaxQueue: r.MaxQueue, Retries: r.Retries, RTTSource: r.RTTSource, Bytes: wanPayload, FileSHA256: got, Timeline: r.Timeline}
	}
	// One stock HTTPS request must finish within the serve command's 90 s
	// limit, so the single-stream baseline reads the first 8 MiB as a range.
	curl := func(scenario string, l wanLink) wanRun {
		t.Helper()
		runs++
		// A name of its own for each request: Docker Desktop shows a file
		// that was just removed and written again late.
		name := fmt.Sprintf("headers-%d", runs)
		headers := filepath.Join(e.work, name)
		if err := os.WriteFile(headers, []byte("Authorization: Bearer "+string(e.token.Bytes)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(headers)
		out, err := exe("curl", "-sS", "--http1.1", "--tlsv1.3", "--cacert", "/work/ca.pem", "-H", "@/work/"+name, "-r", fmt.Sprintf("0-%d", wanCurlBytes-1),
			"-o", "/tmp/curl.bin", "-w", "%{http_code} %{time_total}", fmt.Sprintf("%s/v1/tenants/%s/partners/%s/files/%s", url, e.scope.Tenant, e.scope.Partner, fileID))
		fields := strings.Fields(out)
		if err != nil || len(fields) != 2 || fields[0] != "206" {
			t.Fatalf("%s: stock curl single stream did not read its range: %v %s", scenario, err, out)
		}
		seconds, _ := strconv.ParseFloat(fields[1], 64)
		r := wanRun{Scenario: scenario, Sender: "stock-curl-single-stream-download", Link: l, CPUs: "2", Seconds: seconds, Mbit: float64(wanCurlBytes) * 8 / seconds / 1e6,
			FileSHA256: digestOf("/tmp/curl.bin"), Bytes: wanCurlBytes}
		exe("rm", "-f", "/tmp/curl.bin")
		r.Verified = r.FileSHA256 == e.smallDigest
		if !r.Verified {
			t.Fatalf("%s: stock curl bytes differ", scenario)
		}
		return r
	}
	// The competitor is a stock iperf3 reverse flow: the relay's own CUBIC
	// sends to the client through the same netem band as the download.
	startCompetitor := func(seconds int, background bool) string {
		t.Helper()
		var out string
		var err error
		for attempt := 0; attempt < 5; attempt++ {
			exe("pkill", "iperf3")
			time.Sleep(2 * time.Second)
			cmd := fmt.Sprintf("iperf3 -c %s -R -t %d -i 1 --forceflush", e.relayIP, seconds)
			if background {
				if out, err = exe("sh", "-c", cmd+" > /tmp/iperf.log 2>&1 &"); err != nil {
					t.Fatal(out, err)
				}
				time.Sleep(wanLead * time.Second)
				log, _ := exe("cat", "/tmp/iperf.log")
				if _, n := competitorMbit(log, 1, wanLead); n >= 3 && !strings.Contains(log, "error") {
					return ""
				}
				continue
			}
			if out, err = exe("sh", "-c", cmd); err == nil {
				return out
			}
		}
		t.Fatalf("competitor would not start: %v %s", err, out)
		return ""
	}
	competing := func(transfer func() wanRun) wanRun {
		t.Helper()
		startCompetitor(900, true)
		r := transfer()
		exe("pkill", "iperf3")
		log, _ := exe("cat", "/tmp/iperf.log")
		mean, n := competitorMbit(log, wanLead+1, wanLead+r.Seconds-1)
		if n < 2 {
			t.Fatalf("competitor measured over too few seconds (%d): %s", n, log)
		}
		r.Competitor = mean
		return r
	}
	alone := func(seconds int) float64 {
		t.Helper()
		mean, n := competitorMbit(startCompetitor(wanLead+seconds, false), wanLead+1, float64(wanLead+seconds))
		if n < 2 {
			t.Fatal("competitor alone")
		}
		return mean
	}
	check := func(ok bool, verdict string, args ...any) {
		t.Helper()
		line := fmt.Sprintf(verdict, args...)
		report.Verdicts = append(report.Verdicts, map[bool]string{true: "pass: ", false: "FAIL: "}[ok]+line)
		if !ok {
			t.Error(line)
		}
	}

	lossy := wanLink{DelayMillis: 100, LossPercent: 1, RateMbit: 100, Limit: 2000}
	clean := wanLink{DelayMillis: 100, RateMbit: 100, Limit: 2000}
	branch := wanLink{DelayMillis: 100, RateMbit: 20, Limit: 400}

	if only != "" && want("lossy-accel") {
		shape(lossy)
		report.Runs = append(report.Runs, receive("long-lossy", lossy, accel.MaxLanes))
	}
	if want("lossy") {
		shape(lossy)
		lossCurl := repeated(func() wanRun { return curl("long-lossy", lossy) })
		lossOne := receive("long-lossy", lossy, 1)
		lossAccel := receive("long-lossy", lossy, accel.MaxLanes)
		report.Runs = append(report.Runs, lossCurl, lossOne, lossAccel)
		check(lossAccel.Mbit >= 2*lossCurl.Mbit && lossAccel.Mbit >= 2*lossOne.Mbit,
			"download 100 ms / 1%% loss / 100 Mbit/s: accelerated %.1f Mbit/s vs stock curl %.1f and one lane %.1f (needs 2x both)", lossAccel.Mbit, lossCurl.Mbit, lossOne.Mbit)
	}
	if want("clean") {
		shape(clean)
		cleanOne := receive("long-clean", clean, 1)
		cleanAccel := receive("long-clean", clean, accel.MaxLanes)
		report.Runs = append(report.Runs, cleanOne, cleanAccel)
		check(cleanAccel.Mbit >= 0.8*cleanOne.Mbit, "download 100 ms clean 100 Mbit/s: accelerated %.1f Mbit/s vs one lane %.1f (must not be slower than 0.8x)", cleanAccel.Mbit, cleanOne.Mbit)
	}
	if want("fair") {
		shape(branch)
		branchAlone := alone(15)
		fairOne := competing(func() wanRun { return receive("branch-full-competing", branch, 1) })
		fairAccel := competing(func() wanRun { return receive("branch-full-competing", branch, accel.MaxLanes) })
		report.Runs = append(report.Runs, fairOne, fairAccel)
		check(fairAccel.Seconds >= 15, "download full link: the competing transfer lasted %.0f s, long enough to judge growth (needs 15 s)", fairAccel.Seconds)
		check(fairAccel.Competitor >= 0.8*fairOne.Competitor,
			"download full link: competitor keeps %.1f Mbit/s beside the accelerated receiver vs %.1f beside one lane (alone %.1f; needs 0.8x)", fairAccel.Competitor, fairOne.Competitor, branchAlone)
		check(fairAccel.MeanLanes <= 2, "download full link: the accelerated receiver averaged %.2f lanes, peak %d, beside the competitor (needs at most 2 on average)", fairAccel.MeanLanes, fairAccel.PeakLanes)
	}
	if want("lossyfair") {
		shape(lossy)
		lossyAlone := alone(wanAlone)
		lossyFair := competing(func() wanRun { return receive("long-lossy-competing", lossy, accel.MaxLanes) })
		report.Runs = append(report.Runs, lossyFair)
		check(lossyFair.Competitor >= 0.8*lossyAlone,
			"download lossy link: competitor keeps %.1f Mbit/s beside the accelerated receiver vs %.1f alone (needs 0.8x)", lossyFair.Competitor, lossyAlone)
	}
	for i := range report.Runs {
		r := &report.Runs[i]
		if !strings.HasPrefix(r.Sender, "stock-curl") {
			r.Verified = r.FileSHA256 == e.digest
		}
		check(r.Verified, "%s/%s received exactly its %d payload bytes", r.Scenario, r.Sender, r.Bytes)
	}
	if only != "" {
		check(false, "scenario filter %q set: this run is not complete evidence", only)
	}
}
