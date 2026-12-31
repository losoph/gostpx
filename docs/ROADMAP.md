# План разработки

Принцип: рабочий тул после первой фазы, дальше — наращивание.
Оценки в неделях при неполной занятости; это ориентир, не обязательство.

---

## Phase 0 — Проектирование ✔ выполнено

Исследование аналогов, выбор стека, архитектура, ADR-001…008, схема конфига,
спецификация охвата трафика. Результат — содержимое `docs/`.

---

## Phase 1 — Ядро и CLI ✔ выполнена

Платформенно-нейтральное ядро плюс системный прокси той платформы, на которой
ведётся работа. GUI пока нет вовсе — и это сознательно: ядро отлаживается
командами, к моменту подключения Wails уже есть работающий тул.

- [x] Каркас репозитория, `go.mod`, раскладка пакетов
- [x] `internal/config` — схема TOML, загрузка, валидация с номерами строк,
      дефолты, терпимость к UTF-8 BOM
- [x] Разделение `config.toml` и `state.json` — приложение не переписывает
      конфиг при обычной работе (ADR-007)
- [x] Горячая перезагрузка по `fsnotify` с откатом на старый конфиг при ошибке
- [x] `internal/secrets` — поверх `zalando/go-keyring`: Keychain на macOS,
      Credential Manager на Windows; один API на обе платформы
      _(заменено в Phase 2 файлом `credentials.toml`, [ADR-011](DECISIONS.md#adr-011))_
- [x] `internal/engine` — outbound через `proxy.Proxy` из `tun2socks`,
      ingress: локальные HTTP CONNECT и SOCKS5
- [x] `internal/sysproxy` — реализация для своей платформы
- [x] `internal/cli` — `on|off|toggle|mode|status|set|dns|test|config *`,
      коды возврата, `--json`
- [x] Событийная смена статуса при обрыве (ARCHITECTURE.md §7)

Всё в одном процессе, демона ещё нет.

**Готово, когда:**
`gostpx set socks5://...` → `gostpx on` → трафик браузера идёт через прокси;
`gostpx status` честно показывает охват режима `sysproxy`; правка
`config.toml` в редакторе подхватывается на лету; сломанный конфиг не
применяется и не роняет соединение; пароль лежит в системном хранилище,
а не в файле.

---

## Phase 2 — Вторая платформа, GUI, сборка ✔ закрыта релизом v0.2.0 (2026-10-11)

Итог: трей, окно Настроек и CLI на macOS и Windows; честная проверка апстрима
рукопожатием с распознаванием не того протокола; автопереподключение и «нет сети»
([ADR-018](DECISIONS.md#adr-018)); HTTP-слушатель на `net/http`, loopback напрямую
([ADR-019](DECISIONS.md#adr-019)); `gostpx env` ([ADR-017](DECISIONS.md#adr-017));
охват в подменю «Охват…» ([ADR-020](DECISIONS.md#adr-020)); туннели закрываются
при выключении ([ADR-021](DECISIONS.md#adr-021)); разовая проверка «кто идёт мимо
прокси» ([ADR-022](DECISIONS.md#adr-022)); уведомления об обрыве на обеих ОС;
сборки в GitHub Releases. Ручная приёмка и строки матрицы охвата, ещё не
измеренные руками, переходят в Phase 5 («Сверка фактического охвата»).

- [x] Пароль прокси — `credentials.toml` вместо Keychain / Credential
      Manager ([ADR-011](DECISIONS.md#adr-011)); `go-keyring` удалён
- [x] Windows: `HKCU\...\Internet Settings` +
      `InternetSetOption(INTERNET_OPTION_PROXY_SETTINGS_CHANGED | REFRESH)`
- [x] macOS: `networksetup` с определением активного сетевого сервиса
      (сделано в Phase 1)
- [x] Трей на Wails v3 для macOS: статус (`🟢 вкл` / `🔴 OFF` / `🔴 оборвано` / `🔴 ошибка` / `🟢 CLI`), вкл/выкл, задержка RTT, честный IP, строки охвата по LIMITATIONS, «открыть конфиг», выход (v0.2.0-alpha.1; зависание главного потока устранено в v0.2.0-alpha.2)
- [x] Окно настроек: прокси, DNS, режим, проверка соединения (v0.2.0-alpha.4)
- [x] Флаг `ui.config_writable` — режим «GUI только читает конфиг» (v0.2.0-alpha.4)
- [x] Автозапуск: LaunchAgent (mac) / `HKCU\...\Run` (win) (v0.2.0-alpha.3)
- [x] GitHub Actions: `.exe` (amd64, arm64) по тегу `v*` —
      `.github/workflows/release.yml`
- [x] GitHub Actions: `.app` (universal) — задание `macos` в `release.yml`,
      сборка с CGO под arm64 и amd64, упаковка и подпись через `build/darwin/package.sh`,
      смоук-тест `smoke-macos` на `macos-15-intel` и `macos-latest` блокирует релиз (v0.2.0-alpha.2)
- [x] Иконки трея, цветные текстовые статусы, template-иконка на macOS (v0.2.0-alpha.1)
- [x] Исправления ревизии кодовой базы: изоляция тестовых хуков (gostpxtest), устранение гонки Start/Stop с откатом, безопасный RecoverDanglingProxy, debounced watcher state.json, сериализация трея, autostart=false (v0.2.0-alpha.5)
- [x] Трей на Wails v3 для Windows (`cmd/gostpxw`, ADR-013): цветные `.ico` иконки вкл/OFF/оборвано/ошибка, подсказки tooltip, окно настроек, автозапуск в реестре, смоук-тест `smoke-windows` на `windows-latest` в CI (v0.2.0-alpha.6)
- [x] GitHub Actions: раздельная сборка `gostpxw.exe` (GUI, subsystem windows) и `gostpx.exe` (CLI, subsystem console), проверка гонок `-race` в CI (v0.2.0-alpha.6)
- [x] Hardening по ревизии кода: state.json как часть commit/rollback, подтверждение остановки процесса в `off`, транзакционное сохранение настроек, откат системного прокси к снимку до `Set` (ADR-015), без silent failures (v0.2.0-alpha.7)
- [x] Честная проверка апстрима, применение смены прокси, порог обрыва, автопереподключение и «нет сети» (ADR-018), B1/B2/autoconnect (v0.2.0-alpha.8)
- [x] HTTP-слушатель на `net/http` (обычный HTTP по одному соединению к разным сайтам, M16), честное полузакрытие, loopback напрямую ([ADR-019](DECISIONS.md#adr-019)), `gostpx env` (ADR-017), `off` из Настроек (B4), уведомления macOS при обрыве (B3) (v0.2.0-alpha.9)
- [x] Уведомление ОС об обрыве и восстановлении на macOS (B3, v0.2.0-alpha.9; ручная проверка в `.app` — в приёмке)
- [x] Пароль прежнего прокси не переносится на новый в Настройках (B7, v0.2.0-alpha.10)
- [x] Проверка соединения распознаёт не тот протокол; «Выключить» и смена прокси закрывают открытые туннели ([ADR-021](DECISIONS.md#adr-021)); охват в подменю «Охват…», DoH скрыт из Настроек ([ADR-020](DECISIONS.md#adr-020)) (v0.2.0-alpha.11)
- [x] Уведомление ОС об обрыве и восстановлении на Windows (B3, реализовано в alpha.12, исправлено после Wails v3.1.0 в v0.3.1; ручная приёмка — в Phase 5)
- [x] Итоги фазы оформлены в [PHASE2-RESULTS.md](PHASE2-RESULTS.md)
- [ ] (→ Phase 5) Ручная приёмка на Windows 11: трей `gostpxw.exe`, вкл/выкл, красная иконка при обрыве, «Выход» и выход из сеанса снимают прокси, R4 после «Снять задачу», автозапуск после перезагрузки, окно настроек; матрица W3, W7, W9, W11, W15
- [ ] (→ Phase 5) Фактический охват `sysproxy` на обеих ОС по матрице
      [COVERAGE-TESTS.md](COVERAGE-TESTS.md) занесён в
      [LIMITATIONS.md](LIMITATIONS.md). Windows: W1, W2, W4, W14 ✅;
      macOS: M1 (Safari), M13 (`curl -x`), MR1, MR2, MR4–MR7 ✅; браузеры M2/M3 глазами не проверялись
- [x] Закрывающий релиз v0.2.0 (2026-10-11)

**Готово, когда:** коллега скачивает артефакт из Actions и пользуется на своей
ОС без сборки из исходников.

**Важно:** здесь выясняется реальный охват `sysproxy` на Windows. Ожидание —
Chrome/Edge да, WinHTTP и часть .NET нет, SOCKS5 системно не поддерживается
вовсе. Результат заносится в [LIMITATIONS.md](LIMITATIONS.md) фактами, а не
предположениями, и становится аргументом за Phase 3 — критерий пересмотра
в [ADR-017](DECISIONS.md#adr-017).

---

## Релиз v0.3.0 — безопасность зависимостей и цепочка поставки

- [x] Go 1.27.5 и стабильный Wails v3.1.0; миграция без изменений UI-кода
- [x] `golang.org/x/crypto` v0.62.0 закрывает достижимые GO-2026-6354/6355
- [x] `go mod verify` и `govulncheck` в release CI
- [x] GitHub Actions закреплены по SHA, права токена минимизированы
- [x] `go-modules.txt`, расширенный `SHA256SUMS` и Build Provenance attestation
- [x] Приватный репозиторий перенесён в Google Drive; публичное зеркало отделено
- [x] macOS package.sh собирает и подписывает bundle в чистом local staging
- [x] Рецензия диффа CodeRabbit: 3 замечания исправлены
- [x] Коммит и push main
- [x] Тег `v0.3.0` опубликован в обоих репозиториях; release workflow и артефакты проверены

---

## Патч v0.3.1 — уведомления Windows GUI

- [x] Удалён устаревший pin Wails `beta.25`, отключавший уведомления
- [x] Сохранена структурная проверка layout трея с `recover`
- [x] Windows smoke ждёт готовность трея и проверяет дескрипторы уведомлений
- [x] CodeRabbit: 0 подтверждённых замечаний
- [x] Тег `v0.3.1` опубликован; workflow, checksums и attestation проверены

---

## Патч v0.3.2 — конфликт GUI/CLI и свободные порты

- [x] `Session.Stop()` не трогает живую чужую сессию: неактивный трей не чистит
      `state.json` и не снимает системный прокси CLI (ADR-025)
- [x] `Engine.Start()` подбирает свободную пару портов (до 10 пар со смещением
      `+1`), `config.toml` не переписывается
- [x] Фактические адреса слушателей — в `state.json`, их используют
      `sysproxy.Set`, `status`, `env`, `doctor`
- [x] Треи macOS и Windows берут фактические адреса из `state.json` для
      внешнего IP и проверки «кто идёт мимо прокси»
- [x] Ошибка «адрес занят» распознаётся по-платформенно: на Windows Go отдаёт
      WinSock `10048`, а не `syscall.EADDRINUSE`
- [x] Regression-тесты фикстуры переписаны: раньше они всегда скипались
      (смежные эфемерные порты), теперь выполняются и проходят
- [x] `go vet` и тесты с `-race` для darwin и windows, `go mod verify`,
      `govulncheck` на обеих целях — чисто
- [x] Рецензия CodeRabbit диффа `v0.3.1..HEAD`: `findings: 0`, шесть
      непроверенных замечаний разобраны по коду
- [x] Подтверждено и исправлено: страховочный `sysproxy.Unset(nil, "", "")` при
      выходе трея снимал системный прокси живой CLI-сессии — вызов защищён
      `session.HasForeignLiveOwner`
- [x] Подтверждено и исправлено: «Выключить» и «Отменить переподключение» не
      доходили до внешней CLI-сессии, потому что шли через локальный `Stop`;
      путь переведён на `StopActiveSession`
- [x] Опровергнуто: `EffectiveListenAddrs` больше не читает запись после чистого
      останова (нужен `ActiveSession`), а `boundListenAddr` сохраняет хост-форму
      из `config.toml` — тесты на это добавлены
- [x] ADR-025 §5 уточнён: инвариант «одна активная сессия» держится на
      `state.json`; при потерянной записи возможны две сессии на разных парах
- [x] Коммит и push main в оба репозитория
- [x] Тег `v0.3.2` опубликован в обоих репозиториях: прогоны `release.yml`
      `50502249309` (приватный) и `50502262761` (публичный) — `success`, все семь
      работ включая `smoke-macos` на двух образах и `smoke-windows`; ассеты
      проверены — `gostpx-macos-universal.zip: OK` по `SHA256SUMS`, остальные шесть
      совпали с контрольными суммами самого GitHub; шаг attestation создал
      «Attestation created for 8 subjects» в публичном репозитории
- [x] `gh attestation verify` проверен на публичном зеркале `losoph/gostpx` для `v0.3.2` и `v0.3.5` (exit `0` на обоих); прежний 404 возникал из-за неверного репозитория/пути REST (`/attestations` вместо `/attestations/{digest}`)
- [ ] Бэклог (осознанно не меняем без нового ADR): на Windows `WSAEACCES` (10013) не считается «адрес занят» — по ADR-025 §2 ошибки прав доступа не маскируются fallback-портом

---

## Патч v0.3.4 — цветовая индикация состояния сети

- [x] Единая классификация `internal/trayui` (5 состояний: жёлтый — подключение, красный —
      ошибка/обрыв/переподключение, зелёный — подключено desktop/CLI, оранжевый с `!` —
      нет сети, серый — прокси отключён), тесты `internal/trayui/trayui_test.go` (ADR-029)
- [x] macOS-трей: метки menu bar используют символы классификатора; выключено — «Статус:
      прокси отключён», нет сети — `🟠!`
- [x] Windows-трей: `connecting.ico` жёлтая, новая `no_network.ico` (оранжевая с `!`),
      `off.ico` серая; выбор иконки по классификатору
- [x] CLI: символы в `gostpx status` и `gostpx on`; поле `indicator` в `status --json`;
      обновлены CLI.md, LIMITATIONS.md, release-notes
- [x] Ворота, `-race` (13 пакетов), смоук 5/5 + окно настроек, сборки darwin/windows,
      `strings` — зелено; ревью Claude Sonnet 5.5: `NO BLOCKERS`, `тег можно`
- [x] Коммит `6a393fb`, теги `v0.3.4` (приватный/публичный); релиз `v0.3.4` не
      опубликован из-за квоты GitHub Actions artifacts (в workflow `windows`/`macos`
      кэш `setup-go` занимал ~550 МБ до upload)
- [x] Исправлен `.github/workflows/release.yml`: `cache: false` у `setup-go` в
      windows/macos, `retention-days: 3` у `upload-artifact`; кэши и старые
      артефакты/прогоны очищены; тег `v0.3.5` (тот же код + CI-фикс)
- [x] Публичный релиз `v0.3.5` опубликован: workflow `51970563150` — `success`
      (все 7 работ), 8 ассетов, `SHA256SUMS` проверены (macOS zip + 4 exe — OK),
      бинарь `gostpx version v0.3.5`; публичный `v0.3.3` (`51963696827`) — `success`.
      Приватный `release.yml` падает только на `upload-artifact`
      (`Artifact storage quota has been hit`) при 0 артефактов/кэшей в репо и 92 МБ
      по аккаунту — ограничение/баг GitHub для private-репо, не код; сборка/тесты/
      смоук в приватном прогоне проходят.

## Патч v0.3.3 — надёжный `off`/`status`/снимок, быстрый триггер сети, тип `https`

- [x] `StopActiveSession`: ожидание выхода до 10 с (шаг 100 мс), при таймауте
      ни прокси, ни `state.json` не трогаются; после выхода state перечитывается
      и новый живой владелец (`pid` + `session_id`) не задевается; пустые
      адреса в `sysproxy.Unset` не передаются (ADR-027)
- [x] Зомби-PID не живой: на darwin `IsPIDAlive` проверяет `kern.proc.pid`
      (`P_stat != SZOMB`) — тест на реальном зомби-потомке
- [x] `Session.Stop`, `rollbackSession` и ветка обрыва очищают `http_listen`,
      `socks_listen` и `session_id` в `state.json`
- [x] Снимок системного прокси санитизируется при каждом захвате (не только
      при `Restart`): старые, текущие и конфиг-адреса слушателей исключаются
- [x] `gostpx status` — только чтение: при мёртвом PID чинит `state.json` и
      снимок не трогает; читает `sysproxy.Current()`; `sysproxy_unmanaged`,
      `sysproxy_enabled`/`sysproxy_addr`, `sysproxy_disabled` (ADR-027)
- [x] `internal/netwatch`: wake-детектор (обе ОС) и route-сокет `AF_ROUTE`
      на macOS с debounce; `session` прерывает backoff и сразу вызывает
      `VerifyUpstream` (не чаще 500 мс) (ADR-027)
- [x] Тип апстрима `https` (ADR-028): config/url/dialer/health/settings UI;
      строгий TLS, ошибки сертификата/рукопожатия/протокола разведены
- [x] Ворота: `build`/`vet` darwin+windows, `gofmt`, windows-компиляция тестов,
      `go test -race -tags gostpxtest ./internal/...` — зелено (12 пакетов)
- [x] Сборка+`strings` (хуки отсутствуют) и смоук `-tags gostpxtest`: 5/5 итераций
      и окно настроек — PASSED
- [x] Рецензии: opencode — бюджет спринта исчерпан (0/5 000 000, exit 3);
      замена — CodeRabbit CLI (5 verified + 5 unverified) и совет `agy-claude`
      (Claude Opus 5.5, 17 раундов adversarial-review; найдено и исправлено:
      `state.Lock` на всех RMW-путях state.json, `pid_identity` + трёхзначная
      живость владельца, `sameStopRecord`, fail-closed при reuse PID, `sysproxy_mismatch`,
      гонка debouncer, указатель `sysproxy_enabled`, снимок/адреса при ошибке Unset,
      санитизация без cfg-адресов и др.), финальный независимый вердикт
      Claude Sonnet 5.5 — `NO BLOCKERS`, `тег можно`
- [x] Коммит и push main, теги `v0.3.3` в обоих репозиториях; публичный релиз `v0.3.3` (`51963696827`) — `success`, приватный `release.yml` падает только на квоте `upload-artifact` (см. заметку в v0.3.5)
- [x] Серверная часть: сверка `gostpx-arm` и прогон `gostpx test` по `https://`
      на живом плече (`✓ Прокси доступен: ru-cdn.orangerd.ru:2083 (1139 ms)`;
      неверный пароль → 407; юнит `active`, `arm.yaml`/юнит = `ops/gost/`)

---

## Плечо `gostpx-arm`: тип `https` в движке — закрыто в v0.3.3

> Записано 2026-12-25 по итогам [ADR-026](DECISIONS.md#adr-026). Серверная половина плеча поднята
> 25.12.2026 и работает (`aiqu/docs/kb/nodes/nslop.md` §«Плечо `gostpx-arm`»), но сам клиент ходить
> через неё не умеет: `https` отсутствует в наборе допустимых типов апстрима. Это не поломка плеча,
> а отсутствие половины клиентской функциональности; пока не сделано, плечо обслуживает роутер и
> любые клиенты с нативным HTTPS-прокси, а не `gostpx`-сессию.

- [x] `internal/engine/url.go` (`ParseProxyURL`): `https` добавлен (`https://`, порт по умолчанию
      443); `BuildProxyURL` подставляет порт по типу
- [x] `internal/config/config.go`: `ProxyTypeHTTPS`, валидация `allowed: socks5, http, https, ssh`
- [x] `internal/engine/dialer.go`: TLS-handshake (`ServerName = host`, `MinVersion = TLS1.2`,
      системные корни, без `InsecureSkipVerify`) перед `CONNECT`; ошибки сертификата —
      `ErrProxyCertificate`, прочее рукопожатие — `ErrTLSHandshake` (ADR-028)
- [x] `gostpx test` и `doctor`: `407` даёт `ErrAuthFailed` + `ErrCredentialsRejected`, отличимо от
      недоступности; plaintext-HTTP на TLS-приветствие — `ErrInvalidProtocol` с подсказкой выбрать `http`
- [x] секреты: пароль плеча живёт в `credentials.toml` (ADR-011), в `config.toml` и в логах — только
      маска (`MaskURL`); значения узлового файла кредитов не попадают в этот репозиторий вообще

---

## Бэклог апстрима: SSH-ключи и оценка `socks5+tls` (2026-12-31)

Зафиксировано по итогам проверки работы `gostpx v0.3.5` с узлом `nslop` и проектом `agency`
(канон контура со стороны `agency` — `DEV/agnt/docs/kb/gostpx-proxy.md`).

- [x] **Приоритет 1 — `type = "ssh"` с аутентификацией по ключу (`ssh.PublicKeys` / `ssh-agent`) — закрыто в рабочем дереве (2026-12-31, [ADR-030](DECISIONS.md#adr-030)).**
      Добавлено опциональное поле `key_file` в `config.ProxyConfig`, окно Настроек и `gostpx set --show`.
      В `connectSSH` (`internal/engine/dialer.go`): при явном `key_file` используется только этот ключ
      (значение из `credentials.toml` служит только пароль-фразой и не отправляется как `ssh.Password`);
      без `key_file` — `ssh-agent` (`SSH_AUTH_SOCK`, без новых зависимостей), незашифрованные
      `~/.ssh/id_ed25519` / `~/.ssh/id_rsa`, затем `ssh.Password`. Строгая проверка `known_hosts` сохранена.
      Покрыто `internal/engine/ssh_auth_test.go` и `internal/config/ssh_key_test.go`.
- [x] **Приоритет 2 (оценка) — `socks5+tls` — отложено как ненужное сейчас.**
      В `v0.3.5` допустимы `socks5`, `http`, `https`, `ssh`. Сценарий «прокси поверх TLS до `nslop`»
      **уже закрыт** типом `https` (ADR-028, v0.3.3, плечо `gostpx-arm` на `ru-cdn.orangerd.ru:2083`).
      Возвращаться к `socks5+tls` имеет смысл только при появлении потребителя, которому нужен именно
      SOCKS5-over-TLS; тогда потребуется отдельный ADR (инвариант 6a в `CLAUDE.md`).
- [x] **Операционные замечания (проверено 31.12.2026, закрыты кодом до Phase 3):**
      1. `gostpx status` больше не молчит при недоступном апстриме по TCP: если `CheckProxy` возвращает ошибку,
         индикатор переключается на `🔴` и выводится `⚠ апстрим не отвечает на TCP: … (сквозная проверка: gostpx test)`
         (покрыто `internal/cli/status_upstream_warning_test.go`). Полная сквозная проверка по-прежнему через `gostpx test`.
      2. Исправлена ошибка `gostpx off` с `запись состояния изменена другим процессом (PID 0)` при пересечении GUI и CLI:
         если `StopActiveSession` отправил `SIGTERM` подтверждённому владельцу, а тот штатно очистил `state.json`
         (`ActiveSession=false, Reconnecting=false, NetworkDown=false, PID=0, SessionID="", слушатели и снимок пусты`),
         `off` возвращает `nil`, не трогая прокси и чужую причину остановки (`isCleanlyStoppedRecord`,
         покрыто `internal/session/stop_graceful_cleanup_test.go`).
      3. В `agency` для Chromium / `gemini-web login --channel chrome` использовать локальный SOCKS5
         (`127.0.0.1:11080`), а не HTTP (`127.0.0.1:18080`): на HTTP Chrome зависал на доменах Google (заметка контура `agency`).
      4. `nslop-proxy.service` держать только на `127.0.0.1:18082` (не открывать нешифрованный
         SOCKS5+пароль наружу); секреты прокси — только вне git (`credentials.toml` `0600` / `DEV/key.txt`).

---

## Phase 3 — Демон и TUN на macOS (~2–3 нед) — ОТЛОЖЕНА

> **Отложена [ADR-017](DECISIONS.md#adr-017) (2026-09-28).** Охват расширяется
> внутри `sysproxy` (явный прокси на локальных слушателях, `gostpx env`,
> рецепты для программ). Критерий возврата — нужная программа подтверждённо
> не ловится (COVERAGE-TESTS M14/W17 и далее).

Самая тяжёлая фаза. Демон нужен только режиму `tun`, `sysproxy` остаётся без демона ([ADR-016](DECISIONS.md#adr-016)).

- [ ] `cmd/gostpxd` — демон, жизненный цикл, логи, root-owned state-файл
- [ ] `internal/ipc` — JSON-RPC поверх unix-сокета, проверка UID пира
- [ ] Установка LaunchDaemon по явному действию («Включить TUN…»), разовый запрос пароля; удаление так же явно
- [ ] Движок `internal/engine` в демоне для `tun`; `sysproxy` остаётся в UI-процессе (ADR-016); взаимоисключение сессий UI и демона
- [ ] Вернуть `tun2socks` — **только** как TUN-ingress и gVisor-стек;
      `proxy.Proxy` реализовать поверх `DirectDialer` (ADR-010)
- [ ] `internal/tun` — utun, `tun2socks.engine`, MTU по умолчанию
- [ ] Pin-route `/32` до IP прокси через исходный шлюз (ARCHITECTURE.md §6.1)
- [ ] `internal/dns` — локальный DoH-форвардер, порт 53 из TUN в него
- [ ] Корректный teardown при остановке и при аварийном падении демона
- [ ] Определение рабочего IPv6 в сети → предупреждение в статусе

**Готово, когда:** `curl` без переменных окружения, `dig`, UDP-трафик и
приложение, игнорирующее системный прокси, — все идут через прокси; IPv6,
если он есть, честно помечен как идущий мимо.

---

## Phase 4 — TUN на Windows (~2 нед) — ОТЛОЖЕНА ([ADR-017](DECISIONS.md#adr-017))

- [ ] Wintun через `go:embed` DLL, создание адаптера
- [ ] Установка и жизненный цикл Windows-службы
- [ ] Named pipe с DACL под SID пользователя
- [ ] Маршруты и метрики интерфейса

**Готово, когда:** паритет с Phase 3 на Windows 10 и 11.

---

## Phase 5 — Смена сети и индикация (~1 нед) ← **следующая**

Раньше эта фаза называлась «надёжность» и включала kill-switch, bypass-движок
и защиту от утечек. После [ADR-008](DECISIONS.md#adr-008) от неё осталось
следующее:

- [ ] `internal/netwatch`: `SCDynamicStore` на macOS, `NotifyRouteChange2`
      на Windows; переустановка маршрутов при смене сети и выходе из сна
      — **частично v0.3.3**: wake-детектор (обе ОС) и route-сокет `AF_ROUTE`
      на macOS ускоряют перепроверку апстрима (ADR-027); `NotifyRouteChange2`
      на Windows отложен, переустановка маршрутов не делается
- [ ] Переприменение `sysproxy` к новому активному сетевому сервису
      (сознательно отложено в ADR-027)
- [ ] `gostpx doctor` — проверка окружения и сбор диагностики
- [ ] Внятные ошибки в UI вместо тишины
- [ ] Сверка фактического охвата с [LIMITATIONS.md](LIMITATIONS.md) —
      документ нормативный, расхождение считается багом

**Готово, когда:** ноутбук переключается Wi-Fi → Ethernet, уходит в сон и
возвращается — туннель жив; при обрыве статус краснеет немедленно.

---

## Phase 6 — Полировка (по мере надобности)

- [ ] Автообновление из GitHub Releases
- [ ] Локализация ru/en
- [ ] Горячая клавиша переключения
- [ ] Linux — если появится необходимость; движок кроссплатформенный,
      работы только в системном слое

---

## Что осознанно не делаем

- Kill-switch, bypass-листы, заворачивание IPv6, выбор схемы DNS —
  [ADR-008](DECISIONS.md#adr-008)
- Несколько прокси, профили, автоматический failover и балансировка —
  [ADR-012](DECISIONS.md#adr-012)
- Shadowsocks и WireGuard — [ADR-010](DECISIONS.md#adr-010); фаза
  «Протоколы» убрана из плана целиком, ssh уже работает
- Правила маршрутизации по приложениям и процессам — это Proxifier/ProxyBridge,
  прямо исключено из задачи
- Подписки, geoip-базы, наборы правил — это Clash-клиенты
- VLESS / VMess / Reality / Hysteria — потребовали бы сменить ядро на
  sing-box или mihomo и утащить GPL-3.0 (ADR-002)
- Мобильные платформы
