package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/connwatch"
	"github.com/losoph/gostpx/internal/session"
	"github.com/losoph/gostpx/internal/state"
	"github.com/spf13/cobra"
)

var (
	doctorConnections bool
	doctorJSON        bool

	// connwatchTakeSnapshot is a function variable to allow substituting TakeSnapshot in unit tests.
	connwatchTakeSnapshot = connwatch.TakeSnapshot
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Диагностика и проверка соединений мимо прокси",
	RunE: func(cmd *cobra.Command, args []string) error {
		if !doctorConnections {
			cmd.Println("Используйте: gostpx doctor --connections [--json]")
			return nil
		}
		return runDoctorConnections(cmd)
	},
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorConnections, "connections", false, "проверить соединения процессов мимо прокси")
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "вывод в формате JSON")
}

func runDoctorConnections(cmd *cobra.Command) error {
	statePath, err := state.DefaultStatePath()
	if err != nil {
		return newCLIError(ExitGeneralError, err)
	}

	st, _ := state.Load(statePath)
	active := st != nil && st.ActiveSession && st.PID > 0 && session.IsPIDAlive(st.PID)

	if !active {
		if doctorJSON {
			out := map[string]any{
				"active":  false,
				"message": "сессия gostpx не активна (весь трафик идёт напрямую)",
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			cmd.Println(string(data))
			return nil
		}
		cmd.Println("Сессия gostpx не активна (весь трафик идёт напрямую).")
		return nil
	}

	configPath, err := config.DefaultConfigPath()
	if err != nil {
		return newCLIError(ExitGeneralError, err)
	}

	var warnings []string
	cfg, _, err := config.Load(configPath)
	if err != nil || cfg == nil {
		warnings = append(warnings, fmt.Sprintf("конфиг не загружен (%v), использованы значения по умолчанию", err))
		cfg = config.DefaultConfig()
	}

	selfPIDs := []int{os.Getpid()}
	if st != nil && st.PID > 0 {
		selfPIDs = append(selfPIDs, st.PID)
	}

	httpListen := cfg.Sysproxy.HTTPListen
	socksListen := cfg.Sysproxy.SOCKSListen
	if st != nil {
		if st.HTTPListen != "" {
			httpListen = st.HTTPListen
		}
		if st.SOCKSListen != "" {
			socksListen = st.SOCKSListen
		}
	}
	ignore, dnsWarnings := connwatch.BuildIgnore(cmd.Context(), httpListen, socksListen, cfg.Proxy.Host, selfPIDs...)
	warnings = append(warnings, dnsWarnings...)

	snap, err := connwatchTakeSnapshot(cmd.Context())
	if err != nil {
		return newCLIError(ExitGeneralError, fmt.Errorf("ошибка получения соединений: %w", err))
	}

	report := connwatch.ClassifySnapshot(snap, ignore, warnings)

	if doctorJSON {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		cmd.Println(string(data))
		return nil
	}

	cmd.Println(connwatch.FormatCLI(report))
	return nil
}
