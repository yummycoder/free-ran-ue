package ue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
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

// sendTransportHint: backup (true) is sent once per handover; available only
// after a backup. Safe from any goroutine.
func (u *Ue) sendTransportHint(backup bool, why string) {
	if backup {
		if !u.hoHintActive.CompareAndSwap(false, true) {
			return
		}
	} else if !u.hoHintActive.CompareAndSwap(true, false) {
		return
	}
	status := "available"
	if backup {
		status = "backup"
	}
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
		TransportHint bool `json:"transportHint"`
	}
	// The decoder stops after the first JSON value: tolerate trailing bytes.
	if err := json.NewDecoder(bytes.NewReader(payload)).Decode(&notice); err != nil {
		u.RanLog.Errorf("Error unmarshal CHO notice: %+v", err)
		return
	}
	u.RanLog.Infof("CHO notice %d: target %s:%d, execution in %d ms (condEventT1), transport hint %v",
		notice.CondReconfigId, notice.Target.CpIp, notice.Target.CpPort,
		notice.Cond.T1.T1ThresholdUnixMs-time.Now().UnixMilli(), notice.TransportHint)
	if notice.TransportHint {
		u.hoCommandSeen.Store(false)
		u.sendTransportHint(true, "cho-notice")
		// A notice without a following command (execution cancelled) must not
		// leave the MN path on backup.
		wait := time.Until(time.UnixMilli(notice.Cond.T1.T1ThresholdUnixMs)) +
			time.Duration(notice.Cond.T1.DurationMs)*time.Millisecond
		time.AfterFunc(wait, func() {
			if !u.hoCommandSeen.Load() {
				u.sendTransportHint(false, "cho-notice-expired")
			}
		})
	}
}
