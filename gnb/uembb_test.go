package gnb

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
)

// While the N3 reader delivers DL, the handover starts Xn forwarding and sends
// the UE's in-band end marker: every DL packet is either written to the UE
// before the marker or forwarded, none after the marker and none lost.
func TestUeDpEndMarkerOrdering(t *testing.T) {
	mixed := 0
	for round := 0; round < 20; round++ {
		l := logger.NewGnbLogger("error", t.TempDir()+"/gnb.log", false)
		srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ue, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		_ = ue.SetReadBuffer(8 << 20)
		g := &Gnb{GnbLogger: &l, ranDataPlaneServer: srv}
		teid := []byte{0, 0, 0, 7}
		ranUe := &RanUe{dataPlaneAddress: ue.LocalAddr().(*net.UDPAddr), imsiOverride: "imsi-1"}
		var m sync.Map
		m.Store("00000007", ranUe)

		// Xn side: count forwarded frames
		fwdA, fwdB := net.Pipe()
		var forwarded atomic.Int64
		go func() {
			hdr := make([]byte, 4)
			for {
				if _, err := io.ReadFull(fwdB, hdr); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, fwdB, int64(binary.BigEndian.Uint32(hdr))); err != nil {
					return
				}
				forwarded.Add(1)
			}
		}()

		// UE side, read concurrently: direct packets, then exactly one marker,
		// nothing after it
		direct, marker, after := 0, 0, 0
		ueDone := make(chan struct{})
		go func() {
			defer close(ueDone)
			buf := make([]byte, 64)
			for {
				_ = ue.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, err := ue.Read(buf)
				if err != nil {
					return
				}
				switch {
				case string(buf[:n]) == constant.UE_DATA_PLANE_END_MARKER:
					marker++
				case marker > 0:
					after++
				default:
					direct++
				}
			}
		}()
		const total = 1500
		done := make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; i < total; i++ {
				pkt := make([]byte, 8+4)
				pkt[0], pkt[1] = 0x30, 0xff
				binary.BigEndian.PutUint16(pkt[2:], 4)
				copy(pkt[4:8], teid)
				binary.BigEndian.PutUint32(pkt[8:], uint32(i))
				forwardPacketToUe(pkt, srv, &m, &l)
				if i%50 == 49 {
					time.Sleep(100 * time.Microsecond) // keep the test UE socket from overflowing
				}
			}
		}()
		time.Sleep(time.Duration(round%5) * 300 * time.Microsecond)
		ranUe.StartForwarding(fwdA)
		g.armUeDpEndMarker(ranUe, false)
		<-done

		<-ueDone
		time.Sleep(20 * time.Millisecond)
		fwdA.Close()
		srv.Close()
		ue.Close()
		if marker != 1+len(dpEndMarkerRepeats) || after != 0 || int64(direct)+forwarded.Load() != total {
			t.Fatalf("round %d: direct %d forwarded %d marker %d after-marker %d (want %d total, markers 1+repeats, 0 after)",
				round, direct, forwarded.Load(), marker, after, total)
		}
		if direct > 0 && forwarded.Load() > 0 {
			mixed++
		}
	}
	if mixed == 0 {
		t.Fatal("forwarding never took over mid-stream: the test did not exercise the race")
	}
}

type mbbRig struct {
	g     *Gnb
	l     logger.GnbLogger
	srv   *net.UDPConn
	ue    *net.UDPConn
	ranUe *RanUe
	m     sync.Map
}

func newMbbRig(t *testing.T) *mbbRig {
	r := &mbbRig{l: logger.NewGnbLogger("error", t.TempDir()+"/gnb.log", false)}
	var err error
	if r.srv, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	if r.ue, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.srv.Close(); r.ue.Close() })
	r.g = &Gnb{GnbLogger: &r.l, ranDataPlaneServer: r.srv}
	r.ranUe = &RanUe{dataPlaneAddress: r.ue.LocalAddr().(*net.UDPAddr), imsiOverride: "imsi-1"}
	r.m.Store("00000007", r.ranUe)
	return r
}

func (r *mbbRig) dl(i int) {
	pkt := make([]byte, 12)
	pkt[0], pkt[1] = 0x30, 0xff
	binary.BigEndian.PutUint16(pkt[2:], 4)
	copy(pkt[4:8], []byte{0, 0, 0, 7})
	binary.BigEndian.PutUint32(pkt[8:], uint32(i))
	forwardPacketToUe(pkt, r.srv, &r.m, &r.l)
}

func (r *mbbRig) em() {
	handleEndMarker([]byte{0x30, gtpMsgTypeEndMarker, 0, 0, 0, 0, 0, 7}, r.srv, &r.m, r.g)
}

// recv returns what the UE got: "d" per DL packet, "M" for the marker.
func (r *mbbRig) recv(wait time.Duration) string {
	out := ""
	buf := make([]byte, 64)
	for {
		_ = r.ue.SetReadDeadline(time.Now().Add(wait))
		n, err := r.ue.Read(buf)
		if err != nil {
			return out
		}
		if string(buf[:n]) == constant.UE_DATA_PLANE_END_MARKER {
			if !strings.HasSuffix(out, "M") { // repeats of one marker count once
				out += "M"
			}
		} else {
			out += "d"
		}
	}
}

// No hold, no forwarding: direct DL continues until the path-switch End
// Marker, then the marker; nothing direct after it.
func TestUeDpEndMarkerAtUpfEndMarker(t *testing.T) {
	r := newMbbRig(t)
	r.g.armUeDpEndMarker(r.ranUe, false)
	r.dl(0)
	r.dl(1)
	r.em()
	r.dl(2)
	if got := r.recv(100 * time.Millisecond); got != "ddM" {
		t.Fatalf("UE got %q, want ddM", got)
	}
	r.em() // a second End Marker sends nothing
	if got := r.recv(50 * time.Millisecond); got != "" {
		t.Fatalf("after a second End Marker: %q", got)
	}
}

// With a hold End Marker seen, the marker goes at arm time.
func TestUeDpEndMarkerAfterHold(t *testing.T) {
	r := newMbbRig(t)
	r.dl(0)
	r.g.armUeDpEndMarker(r.ranUe, true)
	r.dl(1)
	if got := r.recv(100 * time.Millisecond); got != "dM" {
		t.Fatalf("UE got %q, want dM", got)
	}
}

// No End Marker at all: the marker after endMarkerWait.
func TestUeDpEndMarkerTimer(t *testing.T) {
	r := newMbbRig(t)
	start := time.Now()
	r.g.armUeDpEndMarker(r.ranUe, false)
	if got := r.recv(endMarkerWait + 300*time.Millisecond); got != "M" || time.Since(start) < endMarkerWait {
		t.Fatalf("UE got %q after %v, want M after %v", got, time.Since(start), endMarkerWait)
	}
}

// A failed handover: disarm restores direct DL, and neither its End Marker
// wait nor its timer ends the DL later; a newer handover is not disarmed by
// an older generation.
func TestUeDpEndMarkerDisarm(t *testing.T) {
	r := newMbbRig(t)
	gen := r.g.armUeDpEndMarker(r.ranUe, true) // marker sent
	r.g.disarmUeDpEndMarker(r.ranUe, gen)
	r.dl(0)
	if got := r.recv(100 * time.Millisecond); got != "Md" {
		t.Fatalf("UE got %q, want Md (direct DL back after disarm)", got)
	}
	gen = r.g.armUeDpEndMarker(r.ranUe, false) // waiting for the End Marker / timer
	r.g.disarmUeDpEndMarker(r.ranUe, gen)
	r.em()
	r.dl(1)
	if got := r.recv(endMarkerWait + 300*time.Millisecond); got != "d" {
		t.Fatalf("UE got %q, want d (no marker from a disarmed attempt)", got)
	}
	old := gen
	gen = r.g.armUeDpEndMarker(r.ranUe, true)
	r.g.disarmUeDpEndMarker(r.ranUe, old) // stale: no effect
	r.dl(2)
	if got := r.recv(100 * time.Millisecond); got != "M" {
		t.Fatalf("UE got %q, want M only (stale disarm must not resume DL)", got)
	}
}
