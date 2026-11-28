package gnb

import (
	"encoding/hex"
	"testing"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
)

// Pinned transfer encodings; smf's sn_bridge_test.go decodes the same bytes
// with free5gc/ngap v1.1.3 (the SMF's library).
func TestSnBridgeNotifyTransfer(t *testing.T) {
	for _, c := range []struct {
		cause aper.Enumerated
		want  string
	}{{notifyNotFulf, "400028"}, {notifyFulfill, "400020"}} {
		tr := ie.PDUSessionResourceNotifyTransfer{
			QosFlowNotifyList: &ie.QosFlowNotifyList{List: []ie.QosFlowNotifyItem{{
				QosFlowIdentifier: &ie.QosFlowIdentifier{Value: snBridgeQfi},
				NotificationCause: &ie.NotificationCause{Value: c.cause},
			}}},
		}
		raw, err := ie.MarshalBinary(&tr)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(raw); got != c.want {
			t.Fatalf("cause %d: transfer %s, want %s", c.cause, got, c.want)
		}
	}
	buf, err := buildNotifyTransfer(notifyNotFulf, holdUpfBuffer)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("upf buffer transfer %s", hex.EncodeToString(buf))
	if ab, _ := buildNotifyTransfer(notifyFulfill, holdUpfBuffer); hex.EncodeToString(ab) != "400020" {
		t.Fatalf("upf buffer abort transfer %x, want the plain fulfilled one", ab)
	}
	// the SMF (smf sn_bridge_test.go) expects 600028001040 for the UPF buffer
	if hex.EncodeToString(buf) != "600028001040" {
		t.Fatalf("upf buffer transfer %x changed", buf)
	}
	if msg, err := buildSnBridgeNotify(7, 3, 4, notifyNotFulf); err != nil || len(msg) == 0 {
		t.Fatalf("notify: %v", err)
	}
}
