package trayui

import "testing"

func TestClassifyFiveStates(t *testing.T) {
	cases := []struct {
		name string
		in   Snapshot
		want Indicator
	}{
		{"connecting is yellow", Snapshot{Connecting: true}, IndicatorConnecting},
		{"no network is orange", Snapshot{NetworkDown: true}, IndicatorNoNetwork},
		{"reconnecting is red", Snapshot{NetworkDown: false, Reconnecting: true}, IndicatorError},
		{"active desktop is green", Snapshot{Active: true}, IndicatorConnected},
		{"active CLI is green", Snapshot{Active: true}, IndicatorConnected},
		{"start error is red", Snapshot{Error: "upstream unreachable"}, IndicatorError},
		{"unexpected disconnect is red", Snapshot{DisconnectReason: "upstream timeout"}, IndicatorError},
		{"user disabled is gray", Snapshot{}, IndicatorDisabled},
		{"stopped is gray", Snapshot{DisconnectReason: "stopped"}, IndicatorDisabled},
		{"user disabled is gray", Snapshot{DisconnectReason: "user disabled"}, IndicatorDisabled},
	}
	for _, tc := range cases {
		if got := Classify(tc.in); got != tc.want {
			t.Errorf("%s: Classify(%+v) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestClassifyPriority(t *testing.T) {
	// network down wins over reconnecting and active
	if got := Classify(Snapshot{NetworkDown: true, Reconnecting: true, Active: true}); got != IndicatorNoNetwork {
		t.Fatalf("network down priority: got %v", got)
	}
	// connecting wins over everything
	if got := Classify(Snapshot{Connecting: true, NetworkDown: true, Active: true}); got != IndicatorConnecting {
		t.Fatalf("connecting priority: got %v", got)
	}
	// active wins over stale error/reason
	if got := Classify(Snapshot{Active: true, Error: "old", DisconnectReason: "old"}); got != IndicatorConnected {
		t.Fatalf("active priority: got %v", got)
	}
}

func TestSymbolAndName(t *testing.T) {
	want := map[Indicator]struct{ symbol, name string }{
		IndicatorDisabled:   {"⚪", "gray"},
		IndicatorConnecting: {"🟡", "yellow"},
		IndicatorConnected:  {"🟢", "green"},
		IndicatorNoNetwork:  {"🟠!", "orange"},
		IndicatorError:      {"🔴", "red"},
	}
	for ind, w := range want {
		if got := ind.Symbol(); got != w.symbol {
			t.Errorf("%v Symbol() = %q, want %q", ind, got, w.symbol)
		}
		if got := ind.Name(); got != w.name {
			t.Errorf("%v Name() = %q, want %q", ind, got, w.name)
		}
	}
}
