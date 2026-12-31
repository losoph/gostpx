# Серверная часть плеча: `gostpx-arm` на `nslop`, вход через `tspb`

Записано 25.12.2026 по директиве владельца («подними gost с авторизацией на nslop и зарегистрируй
его на роутере как постоянное плечо, значения кредитов в git не выноси … синхронизируй все настройки
с проектом gostpx, теперь у него появляется серверная часть. В проекте aiqu — именно конфиги, а
архитектура и стек плеча — в gostpx»). До 25.12 у проекта был только клиент; узловая половина описана
здесь, а её файлы — в `aiqu/ops/gost/`.

## Границы владения

| Кусок | Где живёт канон | Что меняется при правке |
|---|---|---|
| Клиент (GUI/трей, CLI, демон, `config.toml`) | этот репозиторий | — |
| Конфиг и юнит узлового сервиса | `aiqu/ops/gost/arm.yaml`, `aiqu/ops/gost/gostpx-arm.service`, ставятся `aiqu/tools/install-node.sh --with-arm` | перезапуск `gostpx-arm.service` (или `gost -R 24h` подхватит сам) |
| Вход с улицы (SNI-рей) | `mtprotoproxy2026/setup-relay-entry.sh` (ветка ARM) + `mtprotoproxy2026/tests/test_relay_entry_arm.sh`, параметры `/etc/relay-entry/relay.env`; проза о релее — `aiqu/docs/kb/relay-entry.md` §«The arm branch» (перенесена туда 26.12.2026) | `nginx -t` + `systemctl reload nginx`, ufw-правило добавляет генератор |
| Креды | узел `/etc/gost/arm.users` (0600), реестр — `aiqu/docs/SECRETS.md`; значение вне git | правка файла: `gost` перечитывает по `reload: 30s`, рестарт не нужен |
| Роутер как потребитель | `aiqu/ops/keenetic/audit-2026-12-25.md` §«Постоянное плечо Proxy3» | `interface Proxy3` → `authentication` + `system configuration save` |

Разделение не формальность: `AGENTS.md` этого репозитория запрещает класть узловые секреты в git, а
`aiqu/AGENTS.md` запрещает править `node/**` руками — поэтому конфиги живут в `ops/` третьего репо,
а описание стека — здесь.

## Форма плеча

`gost 3.3.3` (`go1.27.3 linux/amd64`, `/usr/local/bin/gost`) с `-C /etc/gost/arm.yaml -R 24h`:

- **один сервис, один вход**: `services[].name = arm-https`, `addr = :18443`,
  `handler.type = http` (то есть это обычный HTTP-прокси с `CONNECT`), `listener.type = tls`;
- **авторизация обязательна**: `handler.auther = arm-users` → `authers[].file.path =
  /etc/gost/arm.users`, `reload: 30s`. Файл — комментарий-шапка + одна строка `<login> <password>`
  (длины 9 и 32 символа, замер 25.12); запрос без `Proxy-Authorization` и с неверным паролем получают `407` и соединения не пропускаются
  (замер 25.12.2026 через публичный вход);
- **TLS на том же порту**: `certFile`/`keyFile` указывают на общий lineage certbot
  `nslop.orangerd.ru` (SAN = `nslop` + `cdn` + `ru-cdn`, выпуск до 2027-03-02). Отдельного
  сертификата под плецо нет и не нужно — при условии, что клиент приходит на *served* имя (см. ниже);
- **юнит** `gostpx-arm.service` (`Restart=always`, `RestartSec=5`, `NoNewPrivileges`, `PrivateTmp`,
  свой `StateDirectory=gostpx-arm` и `$HOME`) — отдельный, а не drop-in к `gost-gemini`: тот юнит
  принадлежит другому плечу и править чужие объекты запрещено.

## Как до плеча достучаться

Порт `18443` наружу не слышен: он открыт только внутри WireGuard-сети `10.88.1.0/24`
(`ufw: 18443/tcp ALLOW IN … # gostpx-arm https proxy`). Публичный адрес плеча:

```
https://<login>:<password>@ru-cdn.orangerd.ru:2083
```

`ru-cdn.orangerd.ru` → `tspb` (`185.185.68.254`), `nginx stream` с `ssl_preread` читает SNI и
форвардит на `10.88.1.1:18443`. Два свойства этого входа, оба — следствие замера, а не вкуса:

1. **Без PROXY protocol.** На `:8443`/`:2053` релей добавляет `proxy_protocol on`, потому что там
   nginx на `nslop` терминирует TLS сам и умеет снять заголовок. `gost` терминирует TLS внутри себя,
   а заголовок PROXY перед ClientHello ломает рукопожатие — поэтому ARM-ветка генерирует отдельный
   `map` и свои `server`-блоки без `proxy_protocol`.
2. **SNI обязан быть served-именем.** Клиент валирует сертификат узла, а не «придумывает» имя:
   `ru-cdn.orangerd.ru` входит в SAN lineage 25.12. Новое имя для плеча = новый выпуск certbot, а
   составной lineage уже связан с доступностью релея (обрыв релея = не продлятся три имени,
   `aiqu/docs/kb/nodes/nslop.md` §«Доступ и сеть»).

### Кто умеет, а кто пока нет

| Потребитель | Статус 25.12.2026 | Комментарий |
|---|---|---|
| Keenetic `VKKK`, интерфейс `Proxy3` | **работает** — egress `198.44.125.87 loc=US`, `tls=TLSv1.3`, 646 КБ/с на 10 МБ | NDM умеет `proxy protocol https` с `authentication identity/password`; регистрация консолью, не REST (`audit-2026-12-25.md`, вывод 2) |
| `curl -x https://…` / браузеры с HTTPS-прокси | работает по той же схеме | Basic-creds уходят уже внутри TLS |
| **`gostpx` (этот клиент)** | **работает с v0.3.3** ([ADR-028](DECISIONS.md#adr-028)): тип `type = "https"` в `config.toml` (URL-схема `https://` в `gostpx set`), пункт HTTPS в окне настроек; TLS строгий (`ServerName = host`, `MinVersion = TLS1.2`, системные корни), затем `CONNECT` с Basic-авторизацией внутри TLS. Проверено `gostpx test` на живом плече (`ru-cdn.orangerd.ru:2083`) | Ошибки разведены: сертификат — `ErrProxyCertificate`, plaintext-HTTP на TLS-приветствие — `ErrInvalidProtocol` с подсказкой выбрать `http` |
| узел `nslop` локально | работает (loopback-через-gost 26.8 МБ/с) | используется как контроль: узкое место не в `gost` |

Плечо обслуживает и роутер (`Proxy3`), и клиентскую сессию `gostpx` (с v0.3.3);
локальный `stunnel`/`socks5→https`-мост не нужен.

## Обновление и проверка

```bash
# состояние и живой listen (nslop)
systemctl status gostpx-arm.service --no-pager | sed -n '1,12p'
ss -tlnp | grep 18443
# конфиг узла = копия git (aiqu)
aiqu/tools/install-node.sh --with-arm --check
# смена кредита: правка /etc/gost/arm.users (0600) → gost перечитает сам ≤30 с →
# обновить interface Proxy3 на роутере и system configuration save
# быстрая проверка с любой машины, что вход живой и авторизация работает
curl -sx https://<login>:<password>@ru-cdn.orangerd.ru:2083 https://speed.cloudflare.com/cdn-cgi/trace
# без пароля (или с неверным) ожидается HTTP 407, а не чужой egress; проверять без -v,
# иначе кред уйдёт в лог в base64 (Proxy-Authorization)
```

Что делать при отказе, по порядку: (1) с рабочей машины на узел напрямую — если там 200–255 Б/с при
живом плече, это троттлинг участка RU→`nslop`, а не поломка (`aiqu/docs/kb/nodes/tspb.md`
§«Плечо gostpx»); (2) smoke внутри `tspb` — TLS на `127.0.0.1:2083` с SNI `ru-cdn.orangerd.ru`;
(3) `ufw status numbered` на `tspb` (правило 2083) и на `nslop` (18443 из `10.88.1.0/24`).
Серийные короткие `ssh`-вызовы к обоим узлам убивают собственный доступ: на 2258 стоит `LIMIT`
(`recent` 6/30 с → REJECT), поэтому инструменты обязаны переиспользовать одно соединение
(`ControlMaster=auto`, `ControlPersist=…`).

## Замеры, на которых стоит конструкция (25.12.2026, `speed.cloudflare.com`, 10–20 МБ)

| Путь | Результат |
|---|---|
| `nslop` loopback → `gost :18443` | 26.8 МБ/с |
| `nslop` напрямую с узла | 28.7 МБ/с |
| с рабочей машины → `tspb:2083` → плецо | 1.9–2.6 МБ/с |
| с рабочей машины → `nslop:18443` / `2053` / `993` напрямую | 200–255 Б/с, остановка после 8–11 КБ |
| клиент сквозь роутер (`Proxy3`) | 646 КБ/с на полных 10 МБ (один прогон; медиана `OpenVPN2` за тот же день 615 КБ/с) |

Три разных порта прямого пути дают один и тот же симптом → узкое место не номер порта и не `gost`, а
форма трафика на участке RU→узел; тот же разбор —
`aiqu/docs/kb/relay-entry.md` §«The entry port of the relay — measured, and a link cannot use it»
(16.12.2026, перенесено в aiqu 26.12.2026 из `mtprotoproxy2026/docs/nodes/relay-entry.md`). Отсюда и выбор конструкции: плецо регистрируется через релей.

## Что остаётся открытым

- ~~тип `https` в клиенте (ADR-026)~~ — **закрыто в v0.3.3** ([ADR-028](DECISIONS.md#adr-028)), проверено `gostpx test` на живом плече;
- `Proxy3` не добавлен в `ip policy` роутера и не перевешен на активные маршруты: `dns-proxy route`
  заменяет таблицу целиком, основное плецо владельца — `OpenVPN2`;
- резолв `ru-cdn.orangerd.ru` сейчас идёт через туннель, поэтому `Proxy3` не является полностью
  независимым резервом;
- узел `nslop` хранит lineage certbot: продление сертификата зависит от доступности релея (`:80`).
