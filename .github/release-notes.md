gostpx v0.3.0 — безопасность зависимостей, стабильный Wails v3.1.0 и усиленная цепочка поставки релиза. Переключатель системного прокси для macOS и Windows.

## Что нового в v0.3.0

- **Закрыты достижимые уязвимости SSH:** `golang.org/x/crypto` обновлён до v0.62.0; GO-2026-6354 и GO-2026-6355 больше не воспроизводятся.
- **Стабильный UI-фреймворк:** Wails v3.1.0 вместо beta.25. Архитектурная граница сохранена: `internal/*` не импортирует Wails.
- **Актуальный toolchain:** Go 1.27.5.
- **Проверка цепочки поставки в CI:** `go mod verify`, `govulncheck ./...`, пиннинг GitHub Actions по полному SHA, минимальные права токена и отключённое сохранение checkout credentials.
- **Проверяемый дистрибутив:** в релиз добавляются `go-modules.txt`, расширенный `SHA256SUMS` и GitHub Build Provenance attestation для артефактов.
- **Надёжная упаковка из Google Drive:** macOS bundle подписывается в чистом локальном staging-каталоге; в zip не попадают resource forks, extended attributes, quarantine и ACL.
- **Безопасное публичное зеркало:** приватная история и внутренние документы не публикуются; экспорт остановится при обнаружении почты, токенов, приватных ключей и файлов секретов.

## Установка

- macOS (Apple Silicon и Intel, universal): `gostpx-macos-universal.zip` → распаковать в `/Applications`. При первом запуске: `xattr -dr com.apple.quarantine /Applications/gostpx.app` (подпись ad-hoc).
- Windows x64 / arm64: `gostpxw-windows-*.exe` — трей, `gostpx-windows-*.exe` — CLI.
- Проверить загруженные файлы: `grep 'gostpx-macos-universal.zip$' SHA256SUMS \| shasum -a 256 -c -` (macOS) или `certutil -hashfile <файл> SHA256` (Windows).

## Что было добавлено в v0.2.3

- Нативный инлайн-интерфейс создания и удаления профилей в UI.
- Сквозное применение паролей активных профилей в runtime, CLI и трее.
- Транзакционное сохранение настроек и атомарная запись конфигурации.
