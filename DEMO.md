# Renga Security Quest | Защита за 3–4 минуты

**Главное:** в модели 14 объектов. У четырёх стен уровень Top_Secret. Двум из них не хватало отметки о шифровании. На копии мы исправили только эти две стены. После повторного открытия осталось четыре секретные стены и ни одной проблемы.

## До показа

Откройте PowerShell в папке с `quest.py` и `security_audit_model.rnp`. Нужны Renga 9.1+, Python x64 и pywin32 из [README](README.md). Закройте модель в редакторе. Выполняйте блоки по порядку в одном окне. Для нового показа начните отсюда: каждый раз создаётся отдельная папка. Файлы сдачи не перезаписываются.

~~~powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
if (!(Test-Path -LiteralPath $py)) { $py = (Get-Command python -ErrorAction Stop).Source }
$env:PYTHONUTF8 = '1'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$original = (Resolve-Path .\security_audit_model.rnp -ErrorAction Stop).Path
$hash = (Get-FileHash -LiteralPath $original).Hash
$d = Join-Path $env:TEMP ("RengaDemo-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
$src = Join-Path $d 'start.rnp'
$fixed = Join-Path $d 'fixed.rnp'
Copy-Item -LiteralPath $original -Destination $src -ErrorAction Stop
"Папка показа: $d"
~~~

## 0:00–0:45 | Найти проблему

~~~powershell
& $py -B .\quest.py --dir "$d\before" --log "$d\audit.log" audit $src
if ($LASTEXITCODE -ne 0) { throw 'Аудит не выполнен' }
$r = Get-Content "$d\before\report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$r.top_secret | Format-Table
$r.vulnerable_objects | Format-Table
~~~

«Уровень секретности читаем через пользовательские свойства Renga. Проверяем статус шифрования только у четырёх секретных стен. У стен 100016 и 100017 вместо статуса стоит строка None. Две другие, 100019 и 100021, уже помечены AES-256».

## 0:45–1:30 | Показать, что даже один пробел обнаружится

~~~powershell
& $py -B .\quest.py --dir "$d\before" verify
if ($LASTEXITCODE -ne 0) { throw 'Исходный отчёт не прошёл проверку' }
Get-Content "$d\before\report.sha256"
Copy-Item -LiteralPath "$d\before" -Destination "$d\changed" -Recurse -ErrorAction Stop
[IO.File]::AppendAllText("$d\changed\report.json", ' ', [Text.Encoding]::ASCII)
& $py -B .\quest.py --dir "$d\changed" --log "$d\alert.log" fix $src "$d\blocked.rnp"
if ($LASTEXITCODE -ne 1 -or (Test-Path "$d\blocked.rnp")) { throw 'Проверить отказ' }
~~~

Ожидаемый отказ с кодом 1: `[SECURITY ALERT] Отчет был скомпрометирован!`

«Здесь мы добавили ровно один пробел в копию JSON. Смысл тот же, но хеш точных байтов уже другой. Исправление остановилось до открытия модели. Для такой проверки нужен доверенный эталон SHA-256».

## 1:30–2:30 | Исправить только две стены

~~~powershell
& $py -B .\quest.py --dir "$d\before" --log "$d\fix.log" fix $src $fixed
if ($LASTEXITCODE -ne 0) { throw 'Исправление не выполнено' }
~~~

«Возвращаемся к чистому отчёту. До первой записи проверяем схему, ID и актуальный уровень секретности. Обе записи идут в одной IOperation: Start, запись, проверка и Apply. При исключении до завершения транзакции вызывается Rollback. После сохранения программа заново открывает копию и проверяет результат».

Показать две строки: `ID=100016 'None' → AES-256` и `ID=100017 'None' → AES-256`. Это обновление свойства модели, а не шифрование файла RNP.

## 2:30–3:30 | Повторить и показать результат

~~~powershell
& $py -B .\quest.py --dir "$d\before" --log "$d\repeat.log" fix $src $fixed
if ($LASTEXITCODE -ne 0) { throw 'Ошибка повторного запуска' }
& $py -B .\quest.py --dir "$d\after" --log "$d\after.log" audit $fixed
if ($LASTEXITCODE -ne 0) { throw 'Ошибка повторного аудита' }
& $py -B .\quest.py --dir "$d\after" verify
if ($LASTEXITCODE -ne 0) { throw 'Ошибка проверки итогового отчёта' }
"Исходник не изменён: $((Get-FileHash -LiteralPath $original).Hash -eq $hash)"
~~~

«На том же отчёте повторный запуск пропустил обе стены: изменений ноль. После открытия исправленной модели все четыре секретные стены на месте, уязвимых ноль. Исходная модель осталась прежней».

В конце откройте в [README](README.md) таблицу мер ГОСТ и покажите, где лежат доказательства. Если Renga открывается долго, вместо ожидания покажите **предыдущий записанный прогон**: [аудит](logs/audit.log) (последняя попытка), [отказ](logs/start-refusal.log), [правки](logs/fix.log), [повтор](logs/repeat.log), [итог](logs/after.log). Это результаты стенда Renga 9.4, не вывод текущего запуска. Для возврата к исходному состоянию начните новый показ с оригинала.
