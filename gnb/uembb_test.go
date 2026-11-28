package gnb

import (
	"encoding/binary"
	"io"
	"net"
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

		const total = 3000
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
			}
		}()
		time.Sleep(time.Duration(round%5) * 100 * time.Microsecond)
		ranUe.StartForwarding(fwdA)
		g.armUeDpEndMarker(ranUe, false)
		<-done

		// UE side: direct packets then exactly one marker, nothing after it
		direct, marker, after := 0, 0, 0
		buf := make([]byte, 64)
		for {
			_ = ue.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := ue.Read(buf)
			if err != nil {
				break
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
		time.Sleep(20 * time.Millisecond)
		fwdA.Close()
		srv.Close()
		ue.Close()
		if marker != 1 || after != 0 || int64(direct)+forwarded.Load() != total {
			t.Fatalf("round %d: direct %d forwarded %d marker %d after-marker %d (want %d total, 1 marker, 0 after)",
				round, direct, forwarded.Load(), marker, after, total)
		}
	}
}
