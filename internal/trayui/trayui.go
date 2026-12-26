// Package trayui maps the proxy/network state to a single visual indicator
// shared by the macOS and Windows trays and the CLI status line.
package trayui

// Indicator is the user-visible network/proxy state:
// gray - proxy disabled, yellow - connecting, green - connected (desktop or CLI),
// orange with ! - no local network, red - proxy connection error.
type Indicator int

const (
	IndicatorDisabled Indicator = iota
	IndicatorConnecting
	IndicatorConnected
	IndicatorNoNetwork
	IndicatorError
)

// Symbol returns the emoji/text marker used in the macOS tray label and CLI text.
func (i Indicator) Symbol() string {
	switch i {
	case IndicatorConnecting:
		return "🟡"
	case IndicatorConnected:
		return "🟢"
	case IndicatorNoNetwork:
		return "🟠!"
	case IndicatorError:
		return "🔴"
	default:
		return "⚪"
	}
}

// Name returns the color name used in JSON status output and documentation.
func (i Indicator) Name() string {
	switch i {
	case IndicatorConnecting:
		return "yellow"
	case IndicatorConnected:
		return "green"
	case IndicatorNoNetwork:
		return "orange"
	case IndicatorError:
		return "red"
	default:
		return "gray"
	}
}

// Snapshot is the flattened state used to pick the indicator.
type Snapshot struct {
	Connecting       bool
	NetworkDown      bool
	Reconnecting     bool
	Active           bool // local desktop session or external CLI session is active
	Error            string
	DisconnectReason string
}

func isTerminalStopReason(reason string) bool {
	switch reason {
	case "", "user disabled", "stopped", "quit", "shutdown", "signal":
		return true
	}
	return false
}

// Classify chooses the indicator using the same priority as the trays:
// connecting -> no network -> reconnecting (error) -> active (connected) ->
// last start error -> unexpected disconnect (error) -> disabled.
func Classify(s Snapshot) Indicator {
	switch {
	case s.Connecting:
		return IndicatorConnecting
	case s.NetworkDown:
		return IndicatorNoNetwork
	case s.Reconnecting:
		return IndicatorError
	case s.Active:
		return IndicatorConnected
	case s.Error != "":
		return IndicatorError
	case !isTerminalStopReason(s.DisconnectReason):
		return IndicatorError
	default:
		return IndicatorDisabled
	}
}
