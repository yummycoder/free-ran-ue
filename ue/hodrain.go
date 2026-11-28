package ue

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Make-before-break for the MN handover (gNB -> gNB), see gnb/uembb.go.
//
// At the handover command the UE keeps its old data plane open. The reader of
// that connection keeps delivering its backlog to readFromRan; the source gNB
// ends it with the in-band data-plane end marker after its last direct DL.
// The reader handles the marker after every packet before it, so when it
// arrives the whole backlog is in readFromRan: the old connection is closed
// and the new data plane's DL (held until then) is released. A drain limit
// bounds the wait when no marker comes.

type hoDpDrain struct {
	conn  net.Conn
	start time.Time
	once  sync.Once
	ended chan struct{}
}

func (d *hoDpDrain) end() { d.once.Do(func() { close(d.ended) }) }

// closedGate: no gating (the reader of an established data plane).
var closedGate = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// dpReadState: whether a data-plane reader is waiting in Read (inReadSince,
// unix ns, 0 while it is handling a packet). Kept for every reader in
// Ue.dpReaders so a drain can tell when the old socket is empty.
type dpReadState struct{ inReadSince atomic.Int64 }

// hoIdleLimit: UE_HO_IDLE_MS, default 30 ms. When the source ends its direct DL
// at the handover command (dpEndAtCommand), the drain also ends once the old
// reader has waited that long in Read since the drain started: the backlog is
// gone (the end marker is a datagram; a full socket can drop it). Without
// dpEndAtCommand the source may still send direct DL, so only the marker or
// the drain limit end it.
func hoIdleLimit() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("UE_HO_IDLE_MS")); err == nil && v > 0 {
		return time.Duration(v) * time.Millisecond
	}
	return 30 * time.Millisecond
}

// hoDrainLimit: UE_HO_DRAIN_MS, default 1200 ms: longer than the source gNB's
// own wait for the path-switch End Marker (endMarkerWait, 1 s), after which it
// sends the data-plane end marker anyway.
func hoDrainLimit() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("UE_HO_DRAIN_MS")); err == nil && v > 0 {
		return time.Duration(v) * time.Millisecond
	}
	return 1200 * time.Millisecond
}

// drainOldDp keeps oldDp open until its end marker (or the idle rule, or the
// drain limit), then closes it and opens newDlGate.
func (u *Ue) drainOldDp(oldDp net.Conn, newDlGate chan struct{}, endAtCommand bool) {
	d := &hoDpDrain{conn: oldDp, start: time.Now(), ended: make(chan struct{})}
	u.rwLock.Lock()
	// The marker can beat the handover command (UDP data plane vs TCP N1).
	early := u.earlyDpEndConn == oldDp && time.Since(u.earlyDpEnd) < 2*time.Second
	if u.earlyDpEndConn == oldDp {
		u.earlyDpEnd, u.earlyDpEndConn = time.Time{}, nil
	}
	u.hoDrain = d
	u.rwLock.Unlock()
	if early {
		d.end()
	}
	u.RanLog.Infoln("Make-before-break: reading the source data plane until its end marker")
	limit, idle := hoDrainLimit(), hoIdleLimit()
	var rs *dpReadState
	if v, ok := u.dpReaders.Load(oldDp); ok && endAtCommand {
		rs = v.(*dpReadState)
	}
	go func() {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		why := "end marker"
	wait:
		for {
			select {
			case <-d.ended:
				break wait
			case <-timer.C:
				why = ""
				break wait
			case <-tick.C:
				if rs == nil {
					continue
				}
				t := rs.inReadSince.Load()
				if t == 0 {
					continue
				}
				if since := time.Unix(0, t); since.Before(d.start) {
					t = d.start.UnixNano() // waiting since before the command: count from the drain start
				}
				if time.Since(time.Unix(0, t)) >= idle {
					why = "idle " + idle.String()
					break wait
				}
			}
		}
		// Close before clearing hoDrain: a repeated marker read in between
		// still matches the drain instead of looking like an early marker.
		if err := oldDp.Close(); err != nil {
			u.RanLog.Warnf("Error close old data plane: %+v", err)
		}
		u.rwLock.Lock()
		if u.hoDrain == d {
			u.hoDrain = nil
		}
		u.rwLock.Unlock()
		close(newDlGate)
		if why != "" {
			u.RanLog.Infof("Source data plane drained: %s %v after the handover command; closed", why, time.Since(d.start))
		} else {
			u.RanLog.Warnf("Source data plane: no end marker within %v; closed anyway", limit)
		}
	}()
}

// readDataPlane is the reader of a new master's data plane: DL goes to
// readFromRan once gate is closed (the packets before it wait in the socket).
func (u *Ue) readDataPlane(conn net.Conn, gate <-chan struct{}) {
	buffer := make([]byte, 4096)
	gated := true
	rs := &dpReadState{}
	u.dpReaders.Store(conn, rs)
	defer u.dpReaders.Delete(conn)
	for {
		rs.inReadSince.Store(time.Now().UnixNano())
		n, err := conn.Read(buffer)
		rs.inReadSince.Store(0)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				u.TunLog.Debugln("RAN data plane connection closed")
				return
			}
			u.RanLog.Errorf("Error read from ran data plane: %+v", err)
			return
		}
		tmp := make([]byte, n)
		copy(tmp, buffer[:n])
		if u.dpEndMarker(conn, tmp) || u.dpPathSwitched(conn, tmp) {
			continue
		}
		if gated {
			// The rest of the old backlog goes first.
			<-gate
			gated = false
		}
		u.readFromRan <- tmp
	}
}
