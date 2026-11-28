package ue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

// Transport hint (experiment): the UE tells its MPQUIC client that the MN path
// is about to be interrupted by a handover, and when it is usable again. The
// client turns this into the multipath PATH_BACKUP / PATH_AVAILABLE frames, so
// the server stops scheduling on the MN path during the handover instead of
// filling a path that cannot deliver.
//
// The trigger is the source's CHO notice (gnb/hohint.go), or the handover
// command itself when there is no notice. The resume is sent when the new
// master's DL is released (make-before-break drain done, target ready).
//
// Local channel: one UDP datagram "path-status backup|available <unix_ms>
// <reason>" to UE_HO_HINT_ADDR (default 127.0.0.1:7797; "off" disables).

func hoHintAddr() string {
	v := os.Getenv("UE_HO_HINT_ADDR")
	if v == "off" {
		return ""
	}
	if v == "" {
		return "127.0.0.1:7797"
	}
	return v
}

// Hint state (under hoHintMtx). hoHintGen numbers the handovers that sent a backup; a resume
// or an expiry acts only for the current generation, so a stale timer or a
// late drain goroutine of handover N cannot resume the MN path in the middle
// of handover N+1. hoNoticeGen: generation of a CHO notice not yet followed by
// its command (0 = none).

// startTransportHint sends "backup" and opens a new generation.
func (u *Ue) startTransportHint(why string) uint64 {
	u.hoHintMtx.Lock()
	u.hoHintGen++
	gen := u.hoHintGen
	u.hoHintActive = true
	u.hoHintMtx.Unlock()
	u.writeTransportHint("backup", why)
	return gen
}

// endTransportHint sends "available" if gen is still the current generation
// and its backup has not been ended yet.
func (u *Ue) endTransportHint(gen uint64, why string) {
	u.hoHintMtx.Lock()
	if u.hoHintGen != gen || !u.hoHintActive {
		u.hoHintMtx.Unlock()
		return
	}
	u.hoHintActive = false
	u.hoHintMtx.Unlock()
	u.writeTransportHint("available", why)
}

// commandTransportHint: at the handover command, adopt the pending notice's
// generation, or start one (no notice).
func (u *Ue) commandTransportHint() uint64 {
	u.hoHintMtx.Lock()
	g := u.hoNoticeGen
	u.hoNoticeGen = 0
	ok := g != 0 && g == u.hoHintGen && u.hoHintActive
	u.hoHintMtx.Unlock()
	if ok {
		return g
	}
	return u.startTransportHint("handover-command")
}

func (u *Ue) writeTransportHint(status, why string) {
	addr := hoHintAddr()
	if addr == "" {
		return
	}
	msg := fmt.Sprintf("path-status %s %d %s", status, time.Now().UnixMilli(), why)
	c, err := net.Dial("udp", addr)
	if err != nil {
		u.RanLog.Warnf("Transport hint %s: %v", status, err)
		return
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(msg)); err != nil {
		u.RanLog.Warnf("Transport hint %s: %v", status, err)
		return
	}
	u.RanLog.Infof("Transport hint sent: MN path %s (%s)", status, why)
}

// hoSwitchWait: the new master's data plane and the channel its in-band
// path-switched marker closes (gnb/hohint.go sendUeDpPathSwitched).
type hoSwitchWait struct {
	conn net.Conn
	ch   chan struct{}
	once sync.Once
}

// pathSwitchedTimeout bounds the wait for the marker (lost datagrams, an old
// target build).
const pathSwitchedTimeout = time.Second

// dpPathSwitched handles the marker on a data-plane connection; true if pkt
// is the marker (it is not delivered).
func (u *Ue) dpPathSwitched(conn net.Conn, pkt []byte) bool {
	if string(pkt) != constant.UE_DATA_PLANE_PATH_SWITCHED {
		return false
	}
	u.rwLock.Lock()
	w := u.hoSwitch
	u.rwLock.Unlock()
	if w != nil && w.conn == conn {
		w.once.Do(func() { close(w.ch) })
	}
	return true
}

// handleCondReconfig: the CHO notice from the source (gnb/hohint.go).
func (u *Ue) handleCondReconfig(payload []byte) {
	var notice struct {
		CondReconfigId int `json:"condReconfigId"`
		Target         struct {
			CpIp   string `json:"cpIp"`
			CpPort int    `json:"cpPort"`
		} `json:"condRRCReconfig"`
		Cond struct {
			T1 struct {
				T1ThresholdUnixMs int64 `json:"t1ThresholdUnixMs"`
				DurationMs        int   `json:"durationMs"`
			} `json:"condEventT1"`
		} `json:"condExecutionCond"`
		NoticeMs      int  `json:"noticeMs"`
		TransportHint bool `json:"transportHint"`
	}
	// The decoder stops after the first JSON value: tolerate trailing bytes.
	if err := json.NewDecoder(bytes.NewReader(payload)).Decode(&notice); err != nil {
		u.RanLog.Errorf("Error unmarshal CHO notice: %+v", err)
		return
	}
	// The execution time relative to the notice's arrival, on the UE's own
	// clock (t1-Threshold is the gNB's wall clock; kept for the log).
	inMs := notice.NoticeMs
	u.RanLog.Infof("CHO notice %d: target %s:%d, execution in %d ms (condEventT1), transport hint %v",
		notice.CondReconfigId, notice.Target.CpIp, notice.Target.CpPort, inMs, notice.TransportHint)
	if notice.TransportHint {
		gen := u.startTransportHint("cho-notice")
		u.hoHintMtx.Lock()
		u.hoNoticeGen = gen
		u.hoHintMtx.Unlock()
		// A notice without a following command (execution cancelled) must not
		// leave the MN path on backup.
		wait := time.Duration(inMs+notice.Cond.T1.DurationMs) * time.Millisecond
		time.AfterFunc(wait, func() {
			u.hoHintMtx.Lock()
			pending := u.hoNoticeGen == gen
			if pending {
				u.hoNoticeGen = 0
			}
			u.hoHintMtx.Unlock()
			if pending {
				u.endTransportHint(gen, "cho-notice-expired")
			}
		})
	}
}
