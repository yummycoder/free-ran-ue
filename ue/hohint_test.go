package ue

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

func hintListener(t *testing.T) *net.UDPConn {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	t.Setenv("UE_HO_HINT_ADDR", l.LocalAddr().String())
	return l
}

func readHints(l *net.UDPConn, d time.Duration) []string {
	var out []string
	buf := make([]byte, 256)
	for {
		_ = l.SetReadDeadline(time.Now().Add(d))
		n, err := l.Read(buf)
		if err != nil {
			return out
		}
		f := strings.Fields(string(buf[:n]))
		out = append(out, f[1]+":"+f[3])
	}
}

func notice(ms, durMs int) []byte {
	return []byte(fmt.Sprintf(`{"condReconfigId":1,"condRRCReconfig":{"cpIp":"1.2.3.4","cpPort":5},`+
		`"condExecutionCond":{"condEventT1":{"t1ThresholdUnixMs":1,"durationMs":%d}},"noticeMs":%d,"transportHint":true}`,
		durMs, ms))
}

func TestTransportHintGenerations(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	g1 := u.commandTransportHint()  // handover 1 without notice: backup
	u.endTransportHint(g1, "a")     // available
	u.endTransportHint(g1, "b")     // already ended: nothing
	g2 := u.commandTransportHint()  // handover 2: backup
	u.endTransportHint(g1, "stale") // handover 1's late resume: nothing
	u.endTransportHint(g2, "c")     // available
	got := readHints(l, 100*time.Millisecond)
	want := "[backup:handover-command available:a backup:handover-command available:c]"
	if fmt.Sprint(got) != want {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestCondReconfigNoticeAndExpiry(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	// trailing bytes after the JSON value are tolerated
	u.handleCondReconfig(append(notice(20, 30), []byte(" junk")...))
	// no handover command follows: the hint expires after noticeMs + duration
	got := readHints(l, 300*time.Millisecond)
	if fmt.Sprint(got) != "[backup:cho-notice available:cho-notice-expired]" {
		t.Fatalf("got %v", got)
	}
}

func TestCondReconfigCommandAdoptsNotice(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	u.handleCondReconfig(notice(10, 10))
	g := u.commandTransportHint() // adopts the notice's generation: no second backup, no expiry
	time.Sleep(60 * time.Millisecond)
	u.endTransportHint(g, "done")
	got := readHints(l, 200*time.Millisecond)
	if fmt.Sprint(got) != "[backup:cho-notice available:done]" {
		t.Fatalf("got %v", got)
	}
}

func TestStaleNoticeExpiryDoesNotEndNextHandover(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	u.handleCondReconfig(notice(10, 20)) // notice 1, expires at ~30 ms
	g1 := u.commandTransportHint()
	u.endTransportHint(g1, "ho1-done")
	u.handleCondReconfig(notice(500, 500)) // notice 2 before notice 1's timer fires
	time.Sleep(80 * time.Millisecond)      // notice 1's timer has fired: must do nothing
	got := readHints(l, 100*time.Millisecond)
	if fmt.Sprint(got) != "[backup:cho-notice available:ho1-done backup:cho-notice]" {
		t.Fatalf("got %v", got)
	}
}

func TestTransportHintOff(t *testing.T) {
	t.Setenv("UE_HO_HINT_ADDR", "off")
	u := testUe(t)
	g := u.commandTransportHint()
	if g == 0 || !u.hoHintActive {
		t.Fatal("state must still track the handover")
	}
}

func TestDpPathSwitchedMarker(t *testing.T) {
	u := testUe(t)
	g, conn := udpPair(t)
	defer g.Close()
	defer conn.Close()
	_, other := udpPair(t)
	defer other.Close()
	w := &hoSwitchWait{conn: conn, ch: make(chan struct{})}
	u.hoSwitch = w
	if u.dpPathSwitched(conn, []byte("not a marker")) {
		t.Fatal("ordinary packet taken as the marker")
	}
	if !u.dpPathSwitched(other, []byte(constant.UE_DATA_PLANE_PATH_SWITCHED)) {
		t.Fatal("marker must be consumed on any data plane")
	}
	select {
	case <-w.ch:
		t.Fatal("marker on another data plane must not release the wait")
	default:
	}
	u.dpPathSwitched(conn, []byte(constant.UE_DATA_PLANE_PATH_SWITCHED))
	u.dpPathSwitched(conn, []byte(constant.UE_DATA_PLANE_PATH_SWITCHED)) // repeat: no double close
	select {
	case <-w.ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("marker on the new data plane must release the wait")
	}
}
