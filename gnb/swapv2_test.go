package gnb

import (
	"encoding/hex"
	"testing"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

func TestSwapV2NgapRoundTrip(t *testing.T) {
	plmn := ie.PLMNIdentity{Value: aper.OctetString{0x02, 0xf8, 0x39}}
	tai := ie.TAI{PLMNIdentity: &plmn, TAC: &ie.TAC{Value: aper.OctetString{0, 0, 1}}}
	tr := aper.OctetString{0}
	req := message.HandoverRequired{
		AMFUENGAPID:  &ie.AMFUENGAPID{Value: 7},
		RANUENGAPID:  &ie.RANUENGAPID{Value: 3},
		HandoverType: &ie.HandoverType{Value: ie.HandoverTypePresentIntra5gs},
		Cause:        ngapCauseRadioNetwork(ie.CauseRadioNetworkPresentHandoverDesirableForRadioReason),
		TargetID: &ie.TargetID{Choice: &ie.TargetRANNodeID{
			GlobalRANNodeID: &ie.GlobalRANNodeID{Choice: &ie.GlobalN3IWFID{
				PLMNIdentity: &plmn,
				N3IWFID: &ie.N3IWFID{Choice: &ie.N3IWFIDForN3IWFID{
					Value: aper.BitString{Bytes: []byte{0x00, 0x87}, BitLength: 16}}},
			}},
			SelectedTAI: &tai,
		}},
		PDUSessionResourceListHORqd: &ie.PDUSessionResourceListHORqd{List: []ie.PDUSessionResourceItemHORqd{{
			PDUSessionID: &ie.PDUSessionID{Value: 1}, HandoverRequiredTransfer: &tr}}},
		SourceToTargetTransparentContainer: &ie.SourceToTargetTransparentContainer{Value: []byte(`{"imsi":"x"}`)},
	}
	raw, err := req.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("HOREQUIRED %x", raw)
	m, err := message.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := m.(*message.HandoverRequired)
	if !ok || string(got.SourceToTargetTransparentContainer.Value) != `{"imsi":"x"}` {
		t.Fatalf("round trip: %T %+v", m, m)
	}
	a := message.HandoverRequestAcknowledge{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: 7},
		RANUENGAPID: &ie.RANUENGAPID{Value: 9},
		PDUSessionResourceAdmittedList: &ie.PDUSessionResourceAdmittedList{List: []ie.PDUSessionResourceAdmittedItem{{
			PDUSessionID: &ie.PDUSessionID{Value: 1}, HandoverRequestAcknowledgeTransfer: &tr}}},
		TargetToSourceTransparentContainer: &ie.TargetToSourceTransparentContainer{Value: []byte(`{}`)},
	}
	if raw, err = a.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	t.Logf("HOREQACK %x", raw)
	if _, err = message.Parse(raw); err != nil {
		t.Fatal(err)
	}
	f := message.HandoverFailure{AMFUENGAPID: &ie.AMFUENGAPID{Value: 7},
		Cause: ngapCauseRadioNetwork(ie.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem)}
	if raw, err = f.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	t.Logf("HOFAIL %x", raw)
	if _, err = message.Parse(raw); err != nil {
		t.Fatal(err)
	}
}

// Bytes produced by the AMF (nycu-ucr/ngap) for role swap v2.
func TestSwapV2DecodeAmf(t *testing.T) {
	for name, h := range map[string]string{
		"hocmd":  "200c0033000005000a00020007005500020003001d000100003b40050000010100006a0012117b226163636570746564223a747275657d",
		"relcmd": "002900110000020072000400070003000f40020b00",
	} {
		b, _ := hexDecode(h)
		m, err := message.Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		switch name {
		case "hocmd":
			c, ok := m.(*message.HandoverCommand)
			if !ok || c.RANUENGAPID.Value != 3 || string(c.TargetToSourceTransparentContainer.Value) != `{"accepted":true}` {
				t.Fatalf("hocmd: %T %+v", m, m)
			}
		case "relcmd":
			rc, ok := m.(*message.UEContextReleaseCommand)
			if !ok || !isRoleSwapRelease(rc) {
				t.Fatalf("relcmd: %T, role-swap cause not recognised", m)
			}
		}
	}
}
func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
