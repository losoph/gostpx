gostpx v0.3.1 — исправление уведомлений Windows GUI после перехода на Wails v3.1.0. Переключатель системного прокси для macOS и Windows.

## Что исправлено в v0.3.1

- **Windows GUI:** удалён устаревший жёсткий pin Wails `v3.0.0-beta.25`, из-за которого уведомления трея отключались с ошибкой несовпадения версии.
- Вместо проверки точной версии используется структурная проверка приватного layout трея Wails с защитным `recover`.
- Windows smoke-тест теперь проверяет реальные дескрипторы окна и ID иконки трея, необходимые для уведомлений.
- Версия CLI в релизных бинарниках подтверждена: `v0.3.1`.

## Что было в v0.3.0

- Закрыты достижимые уязвимости SSH `GO-2026-6354` и `GO-2026-6355`.
- Wails v3.1.0, Go 1.27.5, `x/crypto v0.62.0`.
- `go mod verify`, `govulncheck`, пиннинг GitHub Actions по SHA, минимальные права токена.
- `go-modules.txt`, расширенный `SHA256SUMS`, Build Provenance attestation.
- Надёжная упаковка macOS из Google Drive без xattrs и resource forks в zip.

## Установка

- macOS (Apple Silicon и Intel, universal): `gostpx-macos-universal.zip` → распаковать в `/Applications`. При первом запуске: `xattr -dr com.apple.quarantine /Applications/gostpx.app` (подпись ad-hoc).
- Windows x64 / arm64: `gostpxw-windows-*.exe` — трей, `gostpx-windows-*.exe` — CLI.
- Проверить macOS-архив: `grep 'gostpx-macos-universal.zip$' SHA256SUMS | shasum -a 256 -c -`.
