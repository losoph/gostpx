# Итоги Phase 2 (включая патчи v0.3.x)

Вторая платформа (Windows), системный трей и окно Настроек (Wails v3), автозапуск,
уведомления ОС, именованные профили, релизный конвейер CI и серия стабилизационных
патчей `v0.2.0`…`v0.3.5` (плюс закрытие бэклога до Phase 3).

## Что работает

- **Обе ОС (macOS universal + Windows x64/arm64):**
  - трей macOS (`cmd/gostpx`) и Windows GUI (`cmd/gostpxw`) на Wails v3.1.0 (стабильный,
    [ADR-024](DECISIONS.md#adr-024)), единая пятицветная индикация сети (`internal/trayui`,
    [ADR-029](DECISIONS.md#adr-029));
  - окно Настроек (`internal/settings`) с хирургическим обновлением TOML (комментарии
    сохраняются, [ADR-007](DECISIONS.md#adr-007)), защитой `ui.config_writable`, проверкой
    соединения и выбором именованных профилей ([ADR-023](DECISIONS.md#adr-023));
  - автозапуск: LaunchAgent на macOS, `HKCU\...\Run` на Windows (по умолчанию `false`,
    [ADR-014](DECISIONS.md#adr-014));
  - уведомления ОС об обрыве и восстановлении на macOS (`UserNotifications`) и Windows
    (балун на иконке трея; фикс v0.3.1 после миграции на Wails v3.1.0).
- **Ядро, надёжность и безопасность:**
  - четыре типа апстрима: `socks5`, `http`, `https` ([ADR-028](DECISIONS.md#adr-028)),
    `ssh` с поддержкой ключей `key_file` и `ssh-agent` ([ADR-030](DECISIONS.md#adr-030));
  - пароли (и пароль-фразы зашифрованных SSH-ключей) — только в `credentials.toml` с
    правами `0600` ([ADR-011](DECISIONS.md#adr-011)); `go-keyring` удалён;
  - проверка апстрима рукопожатием с распознаванием не того протокола; автопереподключение
    с backoff и детектом потери локальной сети ([ADR-018](DECISIONS.md#adr-018)); быстрый
    триггер перепроверки через `internal/netwatch` ([ADR-027](DECISIONS.md#adr-027));
  - HTTP-слушатель на `net/http` + `httputil.ReverseProxy`, loopback напрямую
    ([ADR-019](DECISIONS.md#adr-019)), закрытие открытых туннелей при выключении и смене
    прокси ([ADR-021](DECISIONS.md#adr-021));
  - подбор свободной пары локальных портов ([ADR-025](DECISIONS.md#adr-025)), межпроцессная
    блокировка `state.json` и безопасный `StopActiveSession` / `status`
    ([ADR-027](DECISIONS.md#adr-027)); исправлена ложная ошибка `PID 0` при штатном выходе
    останавливаемого владельца;
  - `gostpx status` честно предупреждает о недоступности апстрима по TCP;
  - `gostpx env` ([ADR-017](DECISIONS.md#adr-017)) и разовая проверка «кто идёт мимо прокси»
    `gostpx doctor --connections` ([ADR-022](DECISIONS.md#adr-022));
  - релизный CI (`.github/workflows/release.yml`): Go 1.27.5, `govulncheck`, `go mod verify`,
    Actions по SHA, `-race` на macOS, smoke-тесты macOS (Intel + ARM) и Windows, проверка
    `strings` на отсутствие тестовых хуков, `SHA256SUMS` и attestation на публичном зеркале
    (`gh attestation verify` подтверждён на `v0.3.2` и `v0.3.5`).

## Что отложено / переходит в Phase 5

- **Phase 3–4 (`tun`, демон `gostpxd`, Wintun):** сознательно отложены
  ([ADR-017](DECISIONS.md#adr-017)); возврат — только если нужная программа подтверждённо
  не ловится в `sysproxy`.
- **Phase 5 (смена сети и сверка охвата):**
  - ручная приёмка матрицы охвата (Windows: W3, W7, W9, W11, W15, WR2–WR6, R3;
    macOS: M2/M3 — Chrome/Edge, Firefox, M4–M12, ручная проверка уведомлений `.app`);
  - `NotifyRouteChange2` на Windows и переприменение `sysproxy` к новому сетевому сервису;
  - `gostpx doctor` (полная диагностика окружения, сбор бандла).
- **Вне кода:** квота артефактов приватного репозитория `losoph/gostpx-private` на GitHub
  Actions (публичный релиз `v0.3.5` успешен).
- **Опционально:** `socks5+tls` не требуется, пока TLS-прокси до `nslop` закрыт типом `https`
  ([ADR-028](DECISIONS.md#adr-028)).
