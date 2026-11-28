package ue

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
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

func TestTransportHintOncePerHandover(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	u.sendTransportHint(false, "x") // available without backup: nothing
	u.sendTransportHint(true, "a")  // backup
	u.sendTransportHint(true, "b")  // duplicate: nothing
	u.sendTransportHint(false, "c") // available
	u.sendTransportHint(false, "d") // duplicate: nothing
	got := readHints(l, 100*time.Millisecond)
	if fmt.Sprint(got) != "[backup:a available:c]" {
		t.Fatalf("got %v", got)
	}
}

func TestCondReconfigNoticeAndExpiry(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	t1 := time.Now().Add(20 * time.Millisecond).UnixMilli()
	// trailing bytes after the JSON value are tolerated
	u.handleCondReconfig([]byte(fmt.Sprintf(`{"condReconfigId":1,"condRRCReconfig":{"cpIp":"1.2.3.4","cpPort":5},`+
		`"condExecutionCond":{"condEventT1":{"t1ThresholdUnixMs":%d,"durationMs":30}},"transportHint":true} junk`, t1)))
	// no handover command follows: the hint expires after t1 + duration
	got := readHints(l, 300*time.Millisecond)
	if fmt.Sprint(got) != "[backup:cho-notice available:cho-notice-expired]" {
		t.Fatalf("got %v", got)
	}
}

func TestCondReconfigCommandCancelsExpiry(t *testing.T) {
	l := hintListener(t)
	u := testUe(t)
	t1 := time.Now().Add(10 * time.Millisecond).UnixMilli()
	u.handleCondReconfig([]byte(fmt.Sprintf(`{"condExecutionCond":{"condEventT1":{"t1ThresholdUnixMs":%d,"durationMs":10}},"transportHint":true}`, t1)))
	u.hoCommandSeen.Store(true) // what performHandover does at the command
	got := readHints(l, 200*time.Millisecond)
	if fmt.Sprint(got) != "[backup:cho-notice]" {
		t.Fatalf("got %v", got)
	}
}

func TestTransportHintOff(t *testing.T) {
	t.Setenv("UE_HO_HINT_ADDR", "off")
	u := testUe(t)
	u.sendTransportHint(true, "a")
	if !u.hoHintActive.Load() {
		t.Fatal("state must still track the handover")
	}
}
