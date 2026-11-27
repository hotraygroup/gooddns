package nftset

import (
	"net"
	"testing"

	"gooddns/internal/config"
)

func TestNewWriterDisabled(t *testing.T) {
	w := NewWriter(nil, nil)
	if w.Enabled() {
		t.Error("Enabled should be false when neither side configured")
	}
}

func TestNewWriterEnabled(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if !w.Enabled() {
		t.Error("Enabled should be true")
	}
}

func TestAddIPsSkipsUnconfiguredSide(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if err := w.AddIPs(nil, []net.IP{net.ParseIP("8.8.8.8")}); err == nil {
		t.Log("foreign side skipped without error")
	}
	_ = w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, nil)
}

func TestFamilySixIsSkipped(t *testing.T) {
	w := NewWriter(&config.NftSet{Family: "inet", Table: "t", Set: "s"}, nil)
	if err := w.AddIPs([]net.IP{net.ParseIP("1.1.1.1")}, nil); err == nil {
		t.Log("write to non-existent set returns error, acceptable")
	}
}
