package gnb

import (
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

// UE make-before-break for the MN handover (gNB -> gNB).
//
// The UE keeps its old data plane open after the handover command and reads
// it until this gNB's in-band data-plane end marker, which follows the last DL
// packet this gNB writes to the UE directly. Until then the UE holds the DL of
// the new data plane, so the old backlog is delivered first and in order.
//
// Direct DL to the UE ends at the first of:
//   - the UPF End Marker of a DL hold (UPF buffer / SN bridge), already seen
//     before the handover command: the UPF sends nothing more to this gNB;
//   - the start of Xn data forwarding: from then on the N3 reader relays this
//     UE's DL to the target;
//   - otherwise, the UPF End Marker after the path switch (handleEndMarker).

// sendUeDpEndMarker ends the direct DL to the UE with the in-band end marker,
// once per handover generation gen; safe from any goroutine (see
// forwardPacketToUe).
func (g *Gnb) sendUeDpEndMarker(ranUe *RanUe, gen uint64, why string) {
	imsi := ranUe.GetMobileIdentityIMSI()
	ranUe.dlMtx.Lock()
	if ranUe.dlEnded || ranUe.dlEndGen.Load() != gen {
		ranUe.dlMtx.Unlock()
		return
	}
	ranUe.dlEnded = true
	addr := ranUe.GetDataPlaneAddress()
	var err error
	if addr != nil && g.ranDataPlaneServer != nil {
		_, err = g.ranDataPlaneServer.WriteToUDP([]byte(constant.UE_DATA_PLANE_END_MARKER), addr)
	}
	ranUe.dlMtx.Unlock()
	switch {
	case addr == nil:
		g.RanLog.Warnf("UE %s: no data-plane address for the end marker", imsi)
	case err != nil:
		g.RanLog.Warnf("UE %s: send data-plane end marker: %v", imsi, err)
	default:
		g.RanLog.Infof("UE %s: data-plane end marker sent (%s): last direct DL delivered", imsi, why)
		// The marker is a datagram: a full UE socket drops it like any DL
		// packet. Repeat it while that socket drains (duplicates are ignored).
		for _, d := range dpEndMarkerRepeats {
			time.AfterFunc(d, func() {
				ranUe.dlMtx.Lock()
				defer ranUe.dlMtx.Unlock()
				if ranUe.dlEnded && ranUe.dlEndGen.Load() == gen {
					_, _ = g.ranDataPlaneServer.WriteToUDP([]byte(constant.UE_DATA_PLANE_END_MARKER), addr)
				}
			})
		}
	}
}

// dpEndMarkerRepeats: when the end marker is sent again after the first one.
var dpEndMarkerRepeats = []time.Duration{2 * time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond,
	20 * time.Millisecond, 40 * time.Millisecond}

// armUeDpEndMarker is called right after the handover command and returns the
// handover generation. holdEm: the UPF End Marker of a DL hold was seen.
func (g *Gnb) armUeDpEndMarker(ranUe *RanUe, holdEm bool) uint64 {
	gen := ranUe.dlEndGen.Add(1)
	switch {
	case holdEm:
		g.sendUeDpEndMarker(ranUe, gen, "after the UPF End Marker of the DL hold")
	case ranUe.ForwardConn() != nil:
		g.sendUeDpEndMarker(ranUe, gen, "Xn forwarding took over the DL")
	default:
		ranUe.dlEndOnEm.Store(gen)
		// No hold and no forwarding: wait for the path-switch End Marker,
		// bounded (the UE's drain limit, UE_HO_DRAIN_MS, is longer).
		time.AfterFunc(endMarkerWait, func() {
			if ranUe.dlEndOnEm.CompareAndSwap(gen, 0) {
				g.sendUeDpEndMarker(ranUe, gen, "no UPF End Marker within "+endMarkerWait.String())
			}
		})
	}
	return gen
}

// disarmUeDpEndMarker restores direct DL after a failed handover of
// generation gen.
func (g *Gnb) disarmUeDpEndMarker(ranUe *RanUe, gen uint64) {
	if !ranUe.dlEndGen.CompareAndSwap(gen, gen+1) {
		return // a newer handover owns the state
	}
	ranUe.dlEndOnEm.CompareAndSwap(gen, 0)
	ranUe.dlMtx.Lock()
	ranUe.dlEnded = false
	ranUe.dlMtx.Unlock()
}
