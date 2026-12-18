package agent

import (
	"testing"
	"time"
)

func TestAlignedHeartbeatCPU(t *testing.T) {
	var window heartbeatWindow
	first, err := window.sample(nil)
	if err != nil || first != nil {
		t.Fatalf("first tick must establish a baseline: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	second, err := window.sample(nil)
	if err != nil || second == nil || second.CPUPercent == nil || second.StealPercent == nil {
		t.Fatalf("missing aligned sample: %v", err)
	}
	if *second.CPUPercent < 0 || *second.CPUPercent > 100 || *second.StealPercent < 0 || *second.StealPercent > 100 {
		t.Fatal("invalid CPU percentages")
	}
}
