package ue

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
)

// udpPair: a "gNB" sender and the UE's connected socket.
func udpPair(t *testing.T) (gnb *net.UDPConn, ue *net.UDPConn) {
	t.Helper()
	g, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.DialUDP("udp", nil, g.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	// connected socket on the gNB side too, so Write goes to the UE
	g.Close()
	g, err = net.DialUDP("udp", u.RemoteAddr().(*net.UDPAddr), u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	return g, u
}

func testUe(t *testing.T) *Ue {
	l := logger.NewUeLogger("error", t.TempDir()+"/ue.log", false)
	return &Ue{UeLogger: &l, readFromRan: make(chan []byte, 2)}
}

func collect(u *Ue, want int, d time.Duration) []string {
	var got []string
	tm := time.After(d)
	for len(got) < want {
		select {
		case p := <-u.readFromRan:
			got = append(got, string(p))
		case <-tm:
			return got
		}
	}
	return got
}

func checkOrder(t *testing.T, got []string, nOld, nNew int) {
	t.Helper()
	if len(got) != nOld+nNew {
		t.Fatalf("got %d packets, want %d: %v", len(got), nOld+nNew, got)
	}
	for i := 0; i < nOld; i++ {
		if got[i] != fmt.Sprintf("o%d", i) {
			t.Fatalf("pos %d = %s, want o%d (old backlog first, in order)", i, got[i], i)
		}
	}
	for i := 0; i < nNew; i++ {
		if got[nOld+i] != fmt.Sprintf("n%d", i) {
			t.Fatalf("pos %d = %s, want n%d", nOld+i, got[nOld+i], i)
		}
	}
}

// The old backlog is delivered before any DL of the new data plane, also when
// new DL arrives first; the old socket closes at the marker. (The marker read
// before the command: TestMbbMarkerBeforeCommand.)
func TestMbbOldBacklogFirst(t *testing.T) {
	for _, early := range []bool{false} {
		t.Run("markerAfterNewDl", func(t *testing.T) {
			u := testUe(t)
			og, oldDp := udpPair(t)
			ng, newDp := udpPair(t)
			defer og.Close()
			defer ng.Close()
			defer newDp.Close()
			go u.readDataPlane(oldDp, closedChan()) // the running old reader
			const nOld, nNew = 200, 50
			for i := 0; i < nOld; i++ {
				og.Write([]byte(fmt.Sprintf("o%d", i)))
			}
			gate := make(chan struct{})
			u.drainOldDp(oldDp, gate, false)
			go u.readDataPlane(newDp, gate)
			for i := 0; i < nNew; i++ {
				ng.Write([]byte(fmt.Sprintf("n%d", i)))
			}
			_ = early
			time.Sleep(20 * time.Millisecond)
			og.Write([]byte(constant.UE_DATA_PLANE_END_MARKER))
			got := collect(u, nOld+nNew, 2*time.Second)
			checkOrder(t, got, nOld, nNew)
			select {
			case <-gate:
			case <-time.After(time.Second):
				t.Fatal("gate not opened")
			}
			if _, err := oldDp.Write([]byte("x")); err == nil {
				t.Fatal("old data plane not closed")
			}
		})
	}
}

// The marker read before the handover command (earlyDpEnd) ends the drain.
func TestMbbMarkerBeforeCommand(t *testing.T) {
	u := testUe(t)
	og, oldDp := udpPair(t)
	defer og.Close()
	go u.readDataPlane(oldDp, closedChan())
	og.Write([]byte("o0"))
	og.Write([]byte(constant.UE_DATA_PLANE_END_MARKER))
	if got := collect(u, 1, time.Second); len(got) != 1 {
		t.Fatal("old packet not delivered")
	}
	deadline := time.Now().Add(time.Second)
	for {
		u.rwLock.RLock()
		rec := u.earlyDpEndConn == oldDp
		u.rwLock.RUnlock()
		if rec || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	gate := make(chan struct{})
	start := time.Now()
	u.drainOldDp(oldDp, gate, false)
	select {
	case <-gate:
		if time.Since(start) > 100*time.Millisecond {
			t.Fatalf("early marker not used: %v", time.Since(start))
		}
	case <-time.After(time.Second):
		t.Fatal("gate not opened")
	}
}

// No marker: the drain limit closes the old socket and releases the new DL.
func TestMbbDrainLimit(t *testing.T) {
	t.Setenv("UE_HO_DRAIN_MS", "50")
	t.Setenv("UE_HO_IDLE_MS", "10000")
	u := testUe(t)
	og, oldDp := udpPair(t)
	defer og.Close()
	go u.readDataPlane(oldDp, closedChan())
	gate := make(chan struct{})
	start := time.Now()
	u.drainOldDp(oldDp, gate, false)
	select {
	case <-gate:
		if e := time.Since(start); e < 40*time.Millisecond {
			t.Fatalf("gate opened after %v, before the limit", e)
		}
	case <-time.After(time.Second):
		t.Fatal("gate not opened at the limit")
	}
}

func closedChan() chan struct{} { c := make(chan struct{}); close(c); return c }

// The marker was dropped (full socket): the drain ends once the old reader
// has waited UE_HO_IDLE_MS in Read, after the backlog was delivered in order.
func TestMbbIdleFallback(t *testing.T) {
	t.Setenv("UE_HO_IDLE_MS", "30")
	u := testUe(t)
	og, oldDp := udpPair(t)
	ng, newDp := udpPair(t)
	defer og.Close()
	defer ng.Close()
	defer newDp.Close()
	go u.readDataPlane(oldDp, closedChan())
	for i := 0; i < 100; i++ {
		og.Write([]byte(fmt.Sprintf("o%d", i)))
	}
	time.Sleep(10 * time.Millisecond) // reader registered
	gate := make(chan struct{})
	start := time.Now()
	u.drainOldDp(oldDp, gate, true)
	go u.readDataPlane(newDp, gate)
	for i := 0; i < 20; i++ {
		ng.Write([]byte(fmt.Sprintf("n%d", i)))
	}
	got := collect(u, 120, 2*time.Second)
	checkOrder(t, got, 100, 20)
	if e := time.Since(start); e > 500*time.Millisecond {
		t.Fatalf("idle fallback took %v", e)
	}
}

// Without dpEndAtCommand the source may keep sending direct DL with pauses:
// an idle old socket must not end the drain, only the marker does.
func TestMbbNoIdleWithoutEndAtCommand(t *testing.T) {
	t.Setenv("UE_HO_IDLE_MS", "20")
	u := testUe(t)
	og, oldDp := udpPair(t)
	defer og.Close()
	go u.readDataPlane(oldDp, closedChan())
	time.Sleep(10 * time.Millisecond)
	gate := make(chan struct{})
	u.drainOldDp(oldDp, gate, false)
	go func() {
		for i := 0; i < 3; i++ {
			time.Sleep(60 * time.Millisecond) // pauses longer than the idle limit
			og.Write([]byte(fmt.Sprintf("o%d", i)))
		}
		og.Write([]byte(constant.UE_DATA_PLANE_END_MARKER))
	}()
	got := collect(u, 3, 2*time.Second)
	if len(got) != 3 {
		t.Fatalf("old DL lost after an idle pause: got %v", got)
	}
	select {
	case <-gate:
	case <-time.After(time.Second):
		t.Fatal("gate not opened at the marker")
	}
}
