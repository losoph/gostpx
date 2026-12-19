gostpx v0.3.2 — исправление конфликта GUI/CLI и автоматический выбор свободных портов. Переключатель системного прокси для macOS и Windows.

## Что исправлено в v0.3.2

- **GUI больше не очищает активную CLI-сессию:** неактивный экземпляр трея при выходе не трогает `state.json` и системный прокси, принадлежащие другому живому процессу gostpx.
- **Автоматический fallback портов:** если настроенная пара `HTTP/SOCKS5` занята, движок пробует до 10 следующих пар со смещением `+1`.
- **Windows тоже fallback-ит:** занятый порт распознаётся по WinSock-коду `10048`, а не по `syscall.EADDRINUSE`, которого Go на Windows не возвращает.
- **Фактические адреса слушателей:** сохраняются в `state.json` и используются системным прокси, `gostpx env`, `gostpx status`, `gostpx doctor` и треем (внешний IP, «кто идёт мимо прокси»).
- **`config.toml` не переписывается:** исходные порты остаются в конфиге, фактическая сессия отображается отдельно.
- Добавлены regression-тесты для занятого HTTP-порта, занятого SOCKS5-порта и защиты чужой активной сессии.

## Что было в v0.3.1

- Исправлены уведомления Windows GUI после перехода на Wails v3.1.0.
- Удалён устаревший pin Wails beta.25.
- Windows smoke проверяет дескрипторы уведомлений трея.

## Установка

- macOS (Apple Silicon и Intel, universal): `gostpx-macos-universal.zip` → распаковать в `/Applications`. При первом запуске: `xattr -dr com.apple.quarantine /Applications/gostpx.app` (подпись ad-hoc).
- Windows x64 / arm64: `gostpxw-windows-*.exe` — трей, `gostpx-windows-*.exe` — CLI.
- Проверить macOS-архив: `grep 'gostpx-macos-universal.zip$' SHA256SUMS | shasum -a 256 -c -`.
