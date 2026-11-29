package gnb

import (
	"encoding/json"
	"testing"
)

func TestReconfWithSyncForCell(t *testing.T) {
	var nilR *ueReconfWithSync
	if nilR.forCell("a", 1) != nil {
		t.Fatal("nil in, nil out")
	}
	var r ueReconfWithSync
	if err := json.Unmarshal([]byte(`{"prachOffsetMs":0,"cellPhaseMs":0}`), &r); err != nil {
		t.Fatal(err)
	}
	c := r.forCell("192.168.10.2", 31413)
	if *c.PrachOffsetMs != 0 || *c.CellPhaseMs != 0 || c.SsbPeriodMs != 20 || c.PrachPeriodMs != 10 {
		t.Fatalf("explicit zeros lost: %+v", c)
	}
	d := (&ueReconfWithSync{}).forCell("192.168.10.2", 31413)
	e := (&ueReconfWithSync{}).forCell("192.168.10.6", 31413)
	if *d.PrachOffsetMs != 9 || *d.CellPhaseMs < 0 || *d.CellPhaseMs >= 20 || *d.CellPhaseMs == *e.CellPhaseMs {
		t.Fatalf("defaults: %+v / phases %v %v", d, *d.CellPhaseMs, *e.CellPhaseMs)
	}
	b, _ := json.Marshal(d)
	var back struct {
		PrachOffsetMs int     `json:"prachOffsetMs"`
		CellPhaseMs   float64 `json:"cellPhaseMs"`
	}
	_ = json.Unmarshal(b, &back)
	if back.PrachOffsetMs != 9 || back.CellPhaseMs != *d.CellPhaseMs {
		t.Fatalf("wire: %s", b)
	}
}
