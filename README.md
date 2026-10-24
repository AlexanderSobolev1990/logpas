# LOGPAS - консольный менеджер паролей / terminal login-password manager #

***

## Описание программы / Program description ##

Простой консольный менеджер паролей / Simple terminal login-password manager

Предполагается, что у вас Astra Linux 1.6-1.8, Ubuntu 22.04+ или другой Debian/Ubuntu-подобный дистрибутив и есть директория /home / Suppose you have Astra Linux 1.6-1.8, Ubuntu 22.04+ or another Debian/Ubuntu-like distro and has /home dir

Хранение паролей организовано в зашифрованном файле / Passwords are stored in encrypted file

```
~/.logpas/vault.enc
```

Файл с паролями защищен мастер-паролем, создаваемым при создании файла vault.enc / Vault file is secured by master-password, which is created at vault.enc creation time

***

## Пакеты, требуемые для сборки / Build package requirements ##

```
xclip 
xsel (optional clipboard fallback)
wl-clipboard (optional Wayland clipboard support)
libsodium-dev 
libssl-dev
libboost-program-options-dev
```

Могут быть установлены запуском / Can be installed by launching:

```
install_required.sh
```

***

## Аргументы запуска приложения / Command line arguments ##

```text
Options:
  --help            Show help
  --ver             Show version
  --add arg         Add new 'site' and 'login', 'password' will be requested securely.
                    Usage:
                       logpas --add <site> <login>
  --show arg        Show 'login' and 'password' for specified 'site'.
                    Usage:
                       logpas --show <site>
  --cp arg          Copy 'password' for specified 'site' to clipboard.
                    Note: clipboard will be cleared in 60 sec.
                    Usage:
                       logpas --cp <site>
  --cl arg          Copy 'login' for specified 'site' to clipboard.
                    Note: clipboard will be cleared in 60 sec.
                    Usage:
                       logpas --cl <site>
  --srch arg        Search by 'site' field (partial match)
  --del arg         DELETE 'site' record.
                    Usage:
                       logpas --del <site>
  --upd arg         Update 'login' and 'password' for existing 'site', 'password' will be requested securely.
                    Usage:
                       logpas --upd <site> <login>
  --dec             Decrypt ~/.logpas/vault.enc and save it to ~/.logpas/vault.json
  --enc arg         Encrypt specified JSON file to ~/.logpas/vault.enc with specifying new master-password.
                    WARNING!!! Old vault.enc will be lost!
  --all             Show all records from ~/.logpas/vault.enc to terminal
  --list            Show all sites from ~/.logpas/vault.enc
  --gen arg         Generate password of specified length.
                    Valid characters:
                       a-z A-Z 0-9 !@#$%^&*()_-+=
                    Usage:
                       logpas --gen <length>
  --init            Create a new vault; existing vaults and backups are preserved
  --recover         Validate and restore vault.enc.bak after confirmation
  --passwd          Change the master password
  --lock            Forget the cached key and clear unchanged clipboard values
  --timeout arg     Session idle timeout in seconds (0-3600, default: 120; 0 disables caching)
  --no-cache        Require the master password and do not cache the session
```

***

## Инициализация и совместимость / Initialization and compatibility

Существующий `~/.logpas/vault.enc` открывается с прежним мастер-паролем. Пересоздание и конвертация не нужны. Сохранён формат `LPASS01`: 7 байт magic, соль 16 байт, nonce 12 байт, тег GCM 16 байт и шифротекст. Алгоритмы получения ключа (Argon2id13 с прежними параметрами MODERATE) и шифрования (AES-256-GCM) не изменены. При обычном редактировании соль и ключ сохраняются, а nonce создаётся заново. При смене мастер-пароля создаются новые соль и ключ.

Existing vaults remain compatible with the same master password. No migration is required.

Новое хранилище создаётся явно, с двукратным вводом мастер-пароля:

```sh
logpas --init
logpas --add example.org my-login
```

Отсутствующий или нечитаемый vault не считается пустым. Если имеется резервная копия, программа предлагает `--recover`. Импорт `--enc input.json` по-прежнему поддерживается; для замены существующего vault сначала требуется его текущий мастер-пароль, затем новый пароль дважды. Пустые поля и повторяющиеся сайты при импорте отклоняются.

## Временная разблокировка / Temporary unlocking

После успешной команды ключ остаётся в защищённой, заблокированной в RAM памяти отдельного процесса на **120 секунд бездействия**. Успешная следующая команда обновляет срок; ошибочная команда его не продлевает. Время отсчитывается монотонными часами. Исходный мастер-пароль очищается после получения ключа.

CLI-команды того же пользователя, vault и сеанса используют локальный Unix-сокет. Каталог сокета имеет права `0700`, сокет — `0600`; обе стороны проверяют UID через `SO_PEERCRED`. Используется `XDG_RUNTIME_DIR/logpas`, а при отсутствии `XDG_RUNTIME_DIR` — приватный `/tmp/logpas-<uid>`. Ключ на диск не записывается. Старые `clipboard.key` и `clipboard.key.tmp.*` удаляются при работе с хранилищем.

A per-session agent keeps the key in locked RAM, never in a key file. Authorized CLI clients running as the same user can use the unlocked session. External vault replacement or modification invalidates the cached key. Memory-lock failure is reported rather than silently caching an unlocked allocation.

```sh
logpas --list --timeout 90   # срок этой успешной команды: 90 секунд
logpas --list --no-cache     # забыть ключ и выполнить команду без кэширования
logpas --list --timeout 0    # то же отключение кэширования
logpas --lock               # немедленно заблокировать
```

Значение по умолчанию можно задать переменной `LOGPAS_CACHE_SECONDS` (0–3600 секунд). `--timeout` задаёт срок после текущей команды, а следующие команды без этого параметра используют значение из окружения либо 120 секунд. `--no-cache` имеет приоритет. Отключение кэша ключа не отменяет отдельный таймер буфера обмена.

Просмотр, поиск, список, копирование, добавление и обновление используют разблокированную сессию. `--all`, `--dec`, `--del` и `--passwd` всегда требуют свежего ввода мастер-пароля; удаление дополнительно требует повторного ввода. `--lock` забывает ключ и очищает только оставшиеся в буфере значения LOGPAS. Содержимое vault при блокировке не меняется. Процесс завершается, когда больше нет ключа и ожидающих очистки значений.

## Буфер обмена / Clipboard

Скопированное значение очищается через 60 секунд независимо от тайм-аута разблокировки. Таймер работает после завершения CLI. Повторное копирование обновляет срок. CLIPBOARD и PRIMARY проверяются независимо: LOGPAS очищает каждую selection только если в ней по-прежнему его значение, и сохраняет новое содержимое пользователя. PRIMARY остаётся необязательным для окружений, где он не поддерживается. История стороннего менеджера буфера не управляется LOGPAS.

## Сохранение и восстановление / Saving and recovery

Чтение, изменение и запись защищены общей файловой блокировкой. Ввод паролей для обычных изменений происходит до захвата блокировки; затем данные повторно загружаются под ней, поэтому параллельные изменения не теряются.

При сохранении новый зашифрованный файл синхронизируется, предыдущая версия становится `vault.enc.bak`, и только затем новый файл атомарно заменяет `vault.enc`. Основной путь не удаляется между этими действиями. Резервная копия содержит предыдущую версию, поэтому после `--passwd` она ещё защищена предыдущим мастер-паролем.

```sh
logpas --recover
```

Восстановление сначала расшифровывает резервную копию и проверяет её структуру, затем требует ввести `RESTORE`. При неверном пароле, повреждённой копии или отказе исходный vault не заменяется. Валидная резервная копия сохраняется и после восстановления.

## Проверки / Tests

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

Для интеграционных проверок нужен Python 3.7+. Они используют отдельный тестовый executable с перенаправлением только тестового окружения и инъекцией сбоев; эти механизмы не входят в устанавливаемый `logpas`. Все тестовые vault, сокеты и имитация буфера создаются в `/tmp`, реальное хранилище и системный буфер не затрагиваются. Проверка настоящего 60-секундного таймера увеличивает длительность набора примерно на минуту.
