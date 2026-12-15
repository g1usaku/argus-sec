// Live EN / RU switching for the panel.
//
// `I18N` holds every UI string, keyed the same way in both languages. Static
// markup carries `data-i18n` (text), `data-i18n-placeholder`, `data-i18n-title`
// and `data-i18n-aria-label`; dynamic text set through `setI18n()` also keeps
// its key (and `data-i18n-args`), so `applyTranslations()` can re-translate the
// whole page in place when the language changes, without a reload. Views that
// build text from data (summary, findings, explorer, LLM block) also register
// `onLangChange()` and re-render.
//
// The choice is stored in localStorage under `argus_lang` ("en" or "ru");
// English is the default.

export const LANG_KEY = "argus_lang";
export const LANGS = Object.freeze(["en", "ru"]);
export const DEFAULT_LANG = "en";
const LOCALES = { en: "en-US", ru: "ru-RU" };

export const I18N = {
  en: {
    "page.title": "ARGUS — local panel",
    "brand.sub": "code, secrets and config scanner",
    "lang.group": "Interface language",

    "status.checking": "Checking server…",
    "status.online": "Server is up",
    "status.error": "Server responds with an error",
    "status.offline": "Server is unreachable",
    "status.version": "version {version}",
    "status.retry": "Retry",

    "access.title": "Folders to scan",
    "access.open": "+ Allow access to a folder",
    "access.bannerTitle": "Allow access to folders on this computer",
    "access.close": "Hide",
    "access.hint": "ARGUS opens and scans only the folders you allowed. The list is kept only on this computer, in your profile:",
    "access.suggestionsAria": "Folders and drives of this computer",
    "access.customLabel": "Or enter your own folder",
    "access.customPlaceholder": "C:\\Users\\Name\\Projects or /home/name/code",
    "access.customAdd": "Allow access",
    "access.rootsHintDefault": "Only folders inside the allowed directories can be scanned.",
    "access.rootsHintSome": "Allowed folders: ARGUS can open and scan only these and their subfolders.",
    "access.rootsHintNone": "No allowed folders yet. Allow access to pick a project.",
    "access.rootOpen": "Open in the explorer",
    "access.rootMissing": "Folder not found on this computer",
    "access.sourceUser": "you",
    "access.sourceServer": "server",
    "access.unavailable": "unavailable",
    "access.revoke": "Remove access",
    "access.revokeAria": "Remove access to {path}",
    "access.loadFailed": "Could not load the folder list.",
    "access.suggestionsFailed": "Could not get the folders of this computer.",
    "access.granting": "Allowing access…",
    "access.granted": "Access granted: {path}",
    "access.grantFailed": "Could not allow access.",
    "access.revoked": "Access removed: {path}",
    "access.revokeFailed": "Could not remove access.",
    "access.hasAccess": "Access granted",
    "access.allow": "Allow access",

    "suggest.home": "Home folder",
    "suggest.desktop": "Desktop",
    "suggest.downloads": "Downloads",
    "suggest.documents": "Documents",
    "suggest.root": "Disk root /",
    "suggest.drive": "Drive {name}",

    "explorer.up": "↑ Up",
    "explorer.upTitle": "One level up",
    "explorer.crumbsAria": "Folder path",
    "explorer.refresh": "⟳ Refresh list",
    "explorer.refreshTitle": "Re-read the folder from disk",
    "explorer.filter": "Filter by folder name",
    "explorer.hidden": "Hidden folders",
    "explorer.pick": "Pick an allowed folder",
    "explorer.scanThis": "Scan this folder",
    "explorer.listAria": "Subfolders",
    "explorer.all": "All folders",
    "explorer.selectScan": "Select and scan",
    "explorer.selectScanAria": "Select and scan {name}",
    "explorer.noMatch": "No folders with that name.",
    "explorer.noRoots": "No allowed folders. Allow access above.",
    "explorer.noSubfolders": "No subfolders. This whole folder can be scanned.",
    "explorer.folders": { one: "{count} folder", other: "{count} folders" },
    "explorer.truncated": " (first ones shown)",
    "explorer.shown": "{count} shown",
    "explorer.updated": "updated at {time}",
    "explorer.openFailed": "Could not open the folder.",

    "scan.title": "Run a scan",
    "scan.pathLabel": "Folder path on this computer",
    "scan.pathHint": "Pick a folder in the explorer above or paste a path.",
    "scan.filters": "Filters and exclusions",
    "scan.filtersHint": "By default .git, .venv, venv, node_modules, __pycache__, dist, build, caches, binary and media files are skipped. Comma-separated patterns, a path from the folder root or a name.",
    "scan.exclude": "Also exclude",
    "scan.include": "Scan anyway (exceptions to the filters)",
    "scan.run": "Run scan",
    "scan.running": "Scanning…",
    "scan.progressLlm": "Scanning with LLM, this may take a few minutes…",
    "scan.progress": "Scanning…",
    "scan.done": { one: "Done: {count} finding.", other: "Done: {count} findings." },
    "scan.failed": "Could not run the scan.",

    "llm.toggle": "Use LLM agents (Logic Auditor and Verifier)",
    "llm.checking": "Checking LLM mode…",
    "llm.keyLabel": "Anthropic API key",
    "llm.keySave": "Save key",
    "llm.keyHint": "The key is kept in the system store (Windows Credential Manager, Keychain, Secret Service), not in ARGUS files, and is never shown in full.",
    "llm.keyClear": "Clear key",
    "llm.warning": "Note: LLM mode sends masked code fragments to the provider and uses tokens.",
    "llm.headerOn": "LLM: on",
    "llm.headerOff": "LLM: off",
    "llm.unreachable": "Could not get the LLM mode state.",
    "llm.hintOnKey": "LLM agents are on. Untick the box to turn them off.",
    "llm.hintOnNoKey": "LLM mode is on, but no API key was found: enter it below.",
    "llm.hintOff": "LLM mode is off. Tick the box to turn it on: no server restart needed.",
    "llm.hintProvider": "LLM needs the anthropic package: pip install -e \".[llm]\".",
    "llm.hintNoStore": "Secure key storage is not available on this computer: set the key in the ANTHROPIC_API_KEY environment variable and restart argus-api.",
    "llm.hintLegacy": "The old key from state.json was removed because there is nowhere safe to move it.",
    "llm.keySaved": "API key saved in the system store{label}: {hint}.",
    "llm.keyEnv": "API key comes from the environment ({hint}).",
    "llm.changeFailed": "Could not change LLM mode.",
    "llm.keyEmpty": "Paste an API key.",
    "llm.keySavedMsg": "Key saved in your profile.",
    "llm.enabledMsg": "LLM agents are on for the next scans.",
    "llm.disabledMsg": "LLM agents are off.",
    "llm.keyCleared": "Saved key removed.",

    "results.title": "Summary",
    "results.downloadJson": "Download JSON",
    "results.downloadMd": "Download Markdown",
    "results.byCategory": "By category",
    "results.verification": "Finding verification",
    "results.files": "Files",
    "summary.total": "Total",
    "summary.verified": "Verified: {verified} of {total} ({percent}%), unverified: {unverified}.",
    "summary.none": "No findings.",
    "summary.files": "Collected: {collected}, skipped: {skipped}.",
    "summary.target": "Target: {path}",
    "summary.modeLlm": "mode: deterministic + LLM",
    "summary.mode": "mode: deterministic",
    "summary.time": "time: {time}",

    "agents.run": "Run agents",
    "agents.hint": "Red looks for risk vectors in the chosen folder, Blue proposes a minimal patch, Analyst checks the reasoning and the patch. Local static analysis inside allowed folders only: nothing is executed or written to disk until you explicitly press “Apply patch”.",
    "agents.memory": "Experience memory: {cases} cases, confirmed by you: {confirmed}, false: {falsePositive}, patches applied: {applied}.",
    "agents.apply": "Apply patch",
    "agents.revert": "Revert",
    "agents.confirmApply": "Change file {path} on disk?\n\nBefore writing, ARGUS re-checks the path and keeps a backup in your profile.",
    "agents.applied": "Patch applied.",
    "agents.appliedRebased": "Patch applied (rebased onto the changed file).",
    "agents.applyFailed": "Could not apply the patch.",
    "agents.confirmRevert": "Restore the original content of {path}?",
    "agents.reverted": "Change reverted from the backup.",
    "agents.revertFailed": "Could not revert the patch.",
    "agents.patchBlue": "Patch (Blue): ",
    "agents.risk": "Risk: {risk}",
    "agents.markedConfirmed": "Remembered as confirmed.",
    "agents.markedFalse": "Remembered as a false positive.",
    "agents.markFailed": "Could not save the mark.",
    "agents.real": "This is a real issue",
    "agents.falsePositive": "False positive",
    "agents.fromMemory": "from memory",
    "agents.testContext": "test/fixture",
    "agents.count": "Hypotheses: {total}, confirmed: {confirmed}, false: {falsePositive}, needs review: {needsReview}, patches proposed: {patches}. Files not changed.",
    "agents.empty": "The agents found no risks.",
    "agents.needPath": "Enter a folder in the “Run a scan” form.",
    "agents.running": "Red, Blue and Analyst are analysing the code…",
    "agents.done": "Done. Patches are shown as a preview, nothing was written to disk.",
    "agents.runFailed": "Could not run the agents.",

    "verdict.confirmed": "confirmed",
    "verdict.false_positive": "false positive",
    "verdict.needs_review": "needs review",
    "assess.accept": "patch can be applied",
    "assess.needs_review": "patch needs review",
    "assess.reject": "patch rejected",
    "assess.no_patch": "no safe patch template",
    "vector.sql_injection": "SQL injection",
    "vector.command_injection": "command injection",
    "vector.code_injection": "code execution",
    "vector.insecure_deserialization": "insecure deserialization",
    "vector.broken_access_control": "access control",
    "vector.tls_verification_disabled": "TLS without verification",
    "vector.debug_enabled": "debug mode",
    "vector.hardcoded_secret": "secret in code",
    "vector.insecure_config": "insecure configuration",
    "vector.weak_crypto": "weak cryptography",
    "vector.logic_flaw": "logic flaw",
    "vector.unknown": "risk",
    "source.scanner": "scanner",
    "source.red-heuristic": "Red: heuristic",
    "source.red-llm": "Red: LLM",
    "source.blue-template": "Blue: template",
    "source.blue-llm": "Blue: LLM",
    "shannon.unknown": "SHANNON: status unknown.",
    "shannon.run": "SHANNON: available for manual runs against local test targets.",
    "shannon.configured": "SHANNON: found, but running is off or Docker is missing. Core ARGUS works as usual.",
    "shannon.none": "SHANNON: not configured (optional). Core ARGUS and the agents work without it.",

    "findings.title": "Findings",
    "findings.filtersAria": "Finding filters",
    "findings.severity": "Severity",
    "findings.category": "Category",
    "findings.search": "Search text and path",
    "findings.searchPlaceholder": "e.g. settings.py or debug",
    "findings.verified": "verified",
    "findings.unverified": "not verified",
    "findings.file": "File",
    "findings.rule": "Rule",
    "findings.secret": "Secret",
    "findings.fix": "How to fix: ",
    "findings.none": "No findings. Great result.",
    "findings.noMatch": "Nothing matches the selected filters.",
    "findings.countMore": "Showing {shown} of {matched} (total {total}). Narrow the filters or download JSON.",
    "findings.count": "Showing {shown} of {total}.",

    "sev.critical": "Critical",
    "sev.high": "High",
    "sev.medium": "Medium",
    "sev.low": "Low",
    "sev.info": "Info",
    "cat.secret": "Secrets",
    "cat.config": "Configuration",
    "cat.logic": "Logic",
    "skip.ignored_dir": "ignored folder",
    "skip.ignored_extension": "ignored extension",
    "skip.binary_file": "binary file",
    "skip.file_too_large": "file too large",
    "skip.max_depth_exceeded": "depth limit exceeded",
    "skip.max_files_exceeded": "file count limit exceeded",
    "skip.symlink": "symbolic link",
    "skip.not_regular_file": "not a regular file",
    "skip.unreadable": "no access",
    "skip.excluded_pattern": "excluded by filter",
    "skip.max_total_bytes_exceeded": "total size limit exceeded",
    "common.untitled": "Untitled",
    "footer": "The panel works locally only. Secrets in the report are already masked by the server.",

    "path.empty": "Enter a folder path.",
    "path.nul": "The path must not contain a NUL character.",
    "path.tooLong": "The path is longer than {max} characters.",

    "err.network": "No connection to the ARGUS server. Check that argus-api is running and retry.",
    "err.400.absolute": "Enter a full path, e.g. C:\\Users\\Name\\Projects or /home/name/code.",
    "err.400.tooManyRoots": "Too many allowed folders. Remove the ones you don't need and retry.",
    "err.400.unreadable": "The folder could not be read.",
    "err.400.limit": "A limit in the request exceeds the server limit.",
    "err.400.confirm": "This action needs an explicit confirmation.",
    "err.400.notDir": "The path is not a folder.",
    "err.400.unresolved": "The path cannot be resolved (no permission or a link loop).",
    "err.400.host": "The server rejected the Host header. Open the panel via http://127.0.0.1 or http://localhost.",
    "err.400": "The server rejected the request (400).",
    "err.403.llm": "LLM mode is off. Turn it on with the “Use LLM agents” checkbox.",
    "err.403.ui": "Folder access management is turned off on the server (ARGUS_API_ENABLE_UI=0).",
    "err.403.panel": "The panel is available from this computer only.",
    "err.403.client": "Request refused: folder access can be changed only from the ARGUS panel.",
    "err.403.permission": "No permission to read this folder.",
    "err.403.symlink": "Patch not applied: the file path goes through a symbolic link.",
    "err.403.notInside": "Patch not applied: the folder is no longer allowed.",
    "err.403.shannon": "SHANNON can only run against a local app (localhost) after it is explicitly enabled.",
    "err.403": "Access denied: the folder is outside the allowed directories. Allow access to it in “Folders to scan” (or via ARGUS_API_ALLOWED_ROOTS).",
    "err.404.allowed": "This folder is no longer in the allowed list.",
    "err.404.patch": "Patch not found or expired. Run the agents again.",
    "err.404.shannon": "SHANNON run not found.",
    "err.404": "Folder not found. Check the path.",
    "err.409.applied": "This patch is already applied.",
    "err.409.notApplied": "The patch is not applied, nothing to revert.",
    "err.409.changed": "The file changed after the preview. Run the agents again.",
    "err.409": "This folder is set on the server (ARGUS_API_ALLOWED_ROOTS) and cannot be removed from the panel.",
    "err.422.key": "The API key looks invalid: 20–512 characters without spaces.",
    "err.422.detail": "Invalid request: {detail}.",
    "err.422": "Invalid request: check the folder path.",
    "err.429": "Another scan is running. Wait for it to finish and retry.",
    "err.503.noStore": "This computer has no secure key storage (keyring). Set the key in the ANTHROPIC_API_KEY environment variable.",
    "err.503.store": "The system key store failed. Unlock it or set ANTHROPIC_API_KEY.",
    "err.503.shannon": "SHANNON is unavailable: it is not installed or not configured (ARGUS_SHANNON_CMD).",
    "err.503": "The LLM provider is not configured on the server. Turn LLM off or configure credentials.",
    "err.500.state": "Could not save settings to ~/.argus/state.json. Check permissions on your home folder.",
    "err.500": "Internal server error. See the argus-api log for details.",
    "err.unexpected": "Unexpected server response ({status}).",
    "err.badResponse": "The server returned an invalid response.",
  },

  ru: {
    "page.title": "ARGUS — локальная панель",
    "brand.sub": "сканер кода, секретов и конфигураций",
    "lang.group": "Язык интерфейса",

    "status.checking": "Проверяю сервер…",
    "status.online": "Сервер доступен",
    "status.error": "Сервер отвечает с ошибкой",
    "status.offline": "Сервер недоступен",
    "status.version": "версия {version}",
    "status.retry": "Повторить",

    "access.title": "Папки для проверки",
    "access.open": "+ Разрешить доступ к папке",
    "access.bannerTitle": "Разрешить доступ к папкам компьютера",
    "access.close": "Скрыть",
    "access.hint": "ARGUS открывает и сканирует только те папки, к которым вы разрешили доступ. Список хранится только на этом компьютере, в вашем профиле:",
    "access.suggestionsAria": "Папки и диски этого компьютера",
    "access.customLabel": "Или укажите свою папку",
    "access.customPlaceholder": "C:\\Users\\Имя\\Projects или /home/имя/code",
    "access.customAdd": "Разрешить доступ",
    "access.rootsHintDefault": "Можно сканировать только папки внутри разрешённых каталогов.",
    "access.rootsHintSome": "Разрешённые папки: ARGUS может открывать и сканировать только их и вложенные папки.",
    "access.rootsHintNone": "Пока нет разрешённых папок. Разрешите доступ, чтобы выбрать проект.",
    "access.rootOpen": "Открыть в проводнике",
    "access.rootMissing": "Папка не найдена на этом компьютере",
    "access.sourceUser": "вы",
    "access.sourceServer": "сервер",
    "access.unavailable": "недоступна",
    "access.revoke": "Убрать доступ",
    "access.revokeAria": "Убрать доступ к {path}",
    "access.loadFailed": "Не удалось загрузить список папок.",
    "access.suggestionsFailed": "Не удалось получить список папок компьютера.",
    "access.granting": "Разрешаю доступ…",
    "access.granted": "Доступ разрешён: {path}",
    "access.grantFailed": "Не удалось разрешить доступ.",
    "access.revoked": "Доступ убран: {path}",
    "access.revokeFailed": "Не удалось убрать доступ.",
    "access.hasAccess": "Доступ есть",
    "access.allow": "Разрешить доступ",

    "suggest.home": "Домашняя папка",
    "suggest.desktop": "Рабочий стол",
    "suggest.downloads": "Загрузки",
    "suggest.documents": "Документы",
    "suggest.root": "Корень диска /",
    "suggest.drive": "Диск {name}",

    "explorer.up": "↑ Наверх",
    "explorer.upTitle": "На уровень выше",
    "explorer.crumbsAria": "Путь к папке",
    "explorer.refresh": "⟳ Обновить список",
    "explorer.refreshTitle": "Перечитать папку с диска",
    "explorer.filter": "Фильтр по имени папки",
    "explorer.hidden": "Скрытые папки",
    "explorer.pick": "Выберите разрешённую папку",
    "explorer.scanThis": "Сканировать эту папку",
    "explorer.listAria": "Вложенные папки",
    "explorer.all": "Все папки",
    "explorer.selectScan": "Выбрать и сканировать",
    "explorer.selectScanAria": "Выбрать и сканировать {name}",
    "explorer.noMatch": "Нет папок с таким именем.",
    "explorer.noRoots": "Нет разрешённых папок. Разрешите доступ выше.",
    "explorer.noSubfolders": "Вложенных папок нет. Эту папку можно сканировать целиком.",
    "explorer.folders": { one: "{count} папка", few: "{count} папки", many: "{count} папок", other: "{count} папки" },
    "explorer.truncated": " (показаны первые)",
    "explorer.shown": "показано {count}",
    "explorer.updated": "обновлено в {time}",
    "explorer.openFailed": "Не удалось открыть папку.",

    "scan.title": "Запуск проверки",
    "scan.pathLabel": "Путь к папке на этом компьютере",
    "scan.pathHint": "Выберите папку в проводнике выше или вставьте путь вручную.",
    "scan.filters": "Фильтры и исключения",
    "scan.filtersHint": "По умолчанию пропускаются .git, .venv, venv, node_modules, __pycache__, dist, build, кэши, бинарные и медиафайлы. Шаблоны через запятую, путь от корня папки или имя.",
    "scan.exclude": "Дополнительно исключить",
    "scan.include": "Всё равно проверять (исключения из фильтров)",
    "scan.run": "Запустить скан",
    "scan.running": "Сканирование…",
    "scan.progressLlm": "Идёт сканирование с LLM, это может занять несколько минут…",
    "scan.progress": "Идёт сканирование…",
    "scan.done": "Готово: найдено {count}.",
    "scan.failed": "Не удалось выполнить сканирование.",

    "llm.toggle": "Использовать LLM-агентов (Logic Auditor и Verifier)",
    "llm.checking": "Проверяю LLM-режим…",
    "llm.keyLabel": "Ключ API Anthropic",
    "llm.keySave": "Сохранить ключ",
    "llm.keyHint": "Ключ сохраняется в системном хранилище (Windows Credential Manager, Keychain, Secret Service), а не в файлах ARGUS, и не показывается целиком.",
    "llm.keyClear": "Очистить ключ",
    "llm.warning": "Внимание: LLM-режим отправляет замаскированные фрагменты кода провайдеру и расходует токены.",
    "llm.headerOn": "LLM: включен",
    "llm.headerOff": "LLM: выключен",
    "llm.unreachable": "Не удалось получить состояние LLM-режима.",
    "llm.hintOnKey": "LLM-агенты включены. Снимите галочку, чтобы выключить.",
    "llm.hintOnNoKey": "LLM-режим включён, но ключ API не найден: укажите его ниже.",
    "llm.hintOff": "LLM-режим выключен. Поставьте галочку, чтобы включить: перезапуск сервера не нужен.",
    "llm.hintProvider": "Для LLM нужен пакет anthropic: pip install -e \".[llm]\".",
    "llm.hintNoStore": "Защищённое хранилище ключей недоступно на этом компьютере: задайте ключ переменной окружения ANTHROPIC_API_KEY и перезапустите argus-api.",
    "llm.hintLegacy": "Старый ключ из state.json удалён, потому что его некуда безопасно перенести.",
    "llm.keySaved": "Ключ API сохранён в системном хранилище{label}: {hint}.",
    "llm.keyEnv": "Ключ API берётся из окружения ({hint}).",
    "llm.changeFailed": "Не удалось изменить LLM-режим.",
    "llm.keyEmpty": "Вставьте ключ API.",
    "llm.keySavedMsg": "Ключ сохранён в вашем профиле.",
    "llm.enabledMsg": "LLM-агенты включены для следующих сканирований.",
    "llm.disabledMsg": "LLM-агенты выключены.",
    "llm.keyCleared": "Сохранённый ключ удалён.",

    "results.title": "Сводка",
    "results.downloadJson": "Скачать JSON",
    "results.downloadMd": "Скачать Markdown",
    "results.byCategory": "По категориям",
    "results.verification": "Проверка находок",
    "results.files": "Файлы",
    "summary.total": "Всего",
    "summary.verified": "Проверено: {verified} из {total} ({percent}%), не проверено: {unverified}.",
    "summary.none": "Находок нет.",
    "summary.files": "Собрано: {collected}, пропущено: {skipped}.",
    "summary.target": "Цель: {path}",
    "summary.modeLlm": "режим: детерминированный + LLM",
    "summary.mode": "режим: детерминированный",
    "summary.time": "время: {time}",

    "agents.run": "Запустить агентов",
    "agents.hint": "Red ищет векторы риска в выбранной папке, Blue предлагает минимальный патч, Analyst проверяет обоснованность и патч. Только локальный статический анализ внутри разрешённых папок: ничего не запускается и не записывается на диск, пока вы явно не нажмёте «Применить патч».",
    "agents.memory": "Память опыта: {cases} случаев, подтверждено вами: {confirmed}, ложных: {falsePositive}, применено патчей: {applied}.",
    "agents.apply": "Применить патч",
    "agents.revert": "Откатить",
    "agents.confirmApply": "Изменить файл {path} на диске?\n\nПеред записью ARGUS заново проверит путь и сохранит резервную копию в профиле.",
    "agents.applied": "Патч применён.",
    "agents.appliedRebased": "Патч применён (перенесён на изменённый файл).",
    "agents.applyFailed": "Не удалось применить патч.",
    "agents.confirmRevert": "Вернуть исходное содержимое {path}?",
    "agents.reverted": "Изменение откатено из резервной копии.",
    "agents.revertFailed": "Не удалось откатить патч.",
    "agents.patchBlue": "Патч (Blue): ",
    "agents.risk": "Риск: {risk}",
    "agents.markedConfirmed": "Запомнено как подтверждённое.",
    "agents.markedFalse": "Запомнено как ложное срабатывание.",
    "agents.markFailed": "Не удалось сохранить отметку.",
    "agents.real": "Это реальная проблема",
    "agents.falsePositive": "Ложное срабатывание",
    "agents.fromMemory": "из памяти",
    "agents.testContext": "тест/фикстура",
    "agents.count": "Гипотез: {total}, подтверждено: {confirmed}, ложных: {falsePositive}, нужна проверка: {needsReview}, предложено патчей: {patches}. Файлы не изменены.",
    "agents.empty": "Агенты не нашли рисков.",
    "agents.needPath": "Укажите папку в форме «Запуск проверки».",
    "agents.running": "Red, Blue и Analyst анализируют код…",
    "agents.done": "Готово. Патчи показаны как предпросмотр, на диск ничего не записано.",
    "agents.runFailed": "Не удалось запустить агентов.",

    "verdict.confirmed": "подтверждено",
    "verdict.false_positive": "ложное срабатывание",
    "verdict.needs_review": "нужна проверка",
    "assess.accept": "патч можно применять",
    "assess.needs_review": "патч требует ревью",
    "assess.reject": "патч отклонён",
    "assess.no_patch": "нет безопасного шаблона патча",
    "vector.sql_injection": "SQL-инъекция",
    "vector.command_injection": "инъекция команд",
    "vector.code_injection": "выполнение кода",
    "vector.insecure_deserialization": "небезопасная десериализация",
    "vector.broken_access_control": "контроль доступа",
    "vector.tls_verification_disabled": "TLS без проверки",
    "vector.debug_enabled": "режим отладки",
    "vector.hardcoded_secret": "секрет в коде",
    "vector.insecure_config": "небезопасная конфигурация",
    "vector.weak_crypto": "слабая криптография",
    "vector.logic_flaw": "логическая ошибка",
    "vector.unknown": "риск",
    "source.scanner": "сканер",
    "source.red-heuristic": "Red: эвристика",
    "source.red-llm": "Red: LLM",
    "source.blue-template": "Blue: шаблон",
    "source.blue-llm": "Blue: LLM",
    "shannon.unknown": "SHANNON: статус неизвестен.",
    "shannon.run": "SHANNON: доступен для ручного запуска против локальных тестовых целей.",
    "shannon.configured": "SHANNON: найден, но запуск выключен или нет Docker. Базовый ARGUS работает как обычно.",
    "shannon.none": "SHANNON: не настроен (необязательно). Базовый ARGUS и агенты работают без него.",

    "findings.title": "Находки",
    "findings.filtersAria": "Фильтры находок",
    "findings.severity": "Критичность",
    "findings.category": "Категория",
    "findings.search": "Поиск по тексту и пути",
    "findings.searchPlaceholder": "например, settings.py или debug",
    "findings.verified": "проверено",
    "findings.unverified": "не проверено",
    "findings.file": "Файл",
    "findings.rule": "Правило",
    "findings.secret": "Секрет",
    "findings.fix": "Как исправить: ",
    "findings.none": "Находок нет. Отличный результат.",
    "findings.noMatch": "Ничего не найдено по выбранным фильтрам.",
    "findings.countMore": "Показано {shown} из {matched} (всего {total}). Уточните фильтры или скачайте JSON.",
    "findings.count": "Показано {shown} из {total}.",

    "sev.critical": "Критическая",
    "sev.high": "Высокая",
    "sev.medium": "Средняя",
    "sev.low": "Низкая",
    "sev.info": "Инфо",
    "cat.secret": "Секреты",
    "cat.config": "Конфигурации",
    "cat.logic": "Логика",
    "skip.ignored_dir": "игнорируемая папка",
    "skip.ignored_extension": "игнорируемое расширение",
    "skip.binary_file": "бинарный файл",
    "skip.file_too_large": "превышен размер",
    "skip.max_depth_exceeded": "превышена глубина",
    "skip.max_files_exceeded": "превышен лимит файлов",
    "skip.symlink": "символическая ссылка",
    "skip.not_regular_file": "не обычный файл",
    "skip.unreadable": "нет доступа",
    "skip.excluded_pattern": "исключено фильтром",
    "skip.max_total_bytes_exceeded": "превышен общий объём",
    "common.untitled": "Без названия",
    "footer": "Панель работает только локально. Секреты в отчёте уже замаскированы сервером.",

    "path.empty": "Укажите путь к папке.",
    "path.nul": "Путь не должен содержать NUL-символ.",
    "path.tooLong": "Путь длиннее {max} символов.",

    "err.network": "Нет связи с сервером ARGUS. Проверьте, что argus-api запущен, и повторите.",
    "err.400.absolute": "Укажите полный путь, например C:\\Users\\Имя\\Projects или /home/имя/code.",
    "err.400.tooManyRoots": "Слишком много разрешённых папок. Удалите ненужные и повторите.",
    "err.400.unreadable": "Папку не удалось прочитать.",
    "err.400.limit": "Лимит в запросе превышает серверный лимит.",
    "err.400.confirm": "Нужно явное подтверждение действия.",
    "err.400.notDir": "Указанный путь не является папкой.",
    "err.400.unresolved": "Путь не удаётся разрешить (нет прав доступа или цикл ссылок).",
    "err.400.host": "Сервер отклонил заголовок Host. Откройте панель через http://127.0.0.1 или http://localhost.",
    "err.400": "Сервер отклонил запрос (400).",
    "err.403.llm": "LLM-режим выключен. Включите его галочкой «Использовать LLM-агентов».",
    "err.403.ui": "Управление доступом к папкам выключено на сервере (ARGUS_API_ENABLE_UI=0).",
    "err.403.panel": "Панель доступна только с этого компьютера.",
    "err.403.client": "Запрос отклонён: менять доступ к папкам можно только из панели ARGUS.",
    "err.403.permission": "Нет прав на чтение этой папки.",
    "err.403.symlink": "Патч не применён: путь к файлу проходит через символическую ссылку.",
    "err.403.notInside": "Патч не применён: папка больше не входит в разрешённые.",
    "err.403.shannon": "SHANNON можно запускать только против локального приложения (localhost) после явного включения.",
    "err.403": "Доступ запрещён: папка вне разрешённых каталогов. Разрешите доступ к ней в блоке «Папки для проверки» (или через ARGUS_API_ALLOWED_ROOTS).",
    "err.404.allowed": "Этой папки уже нет в списке разрешённых.",
    "err.404.patch": "Патч не найден или устарел. Запустите агентов заново.",
    "err.404.shannon": "Запуск SHANNON не найден.",
    "err.404": "Папка не найдена. Проверьте путь.",
    "err.409.applied": "Этот патч уже применён.",
    "err.409.notApplied": "Патч не применён, откатывать нечего.",
    "err.409.changed": "Файл изменился после предпросмотра. Запустите агентов заново.",
    "err.409": "Эта папка задана на сервере (ARGUS_API_ALLOWED_ROOTS), убрать её из панели нельзя.",
    "err.422.key": "Ключ API выглядит некорректно: 20–512 символов без пробелов.",
    "err.422.detail": "Некорректный запрос: {detail}.",
    "err.422": "Некорректный запрос: проверьте путь к папке.",
    "err.429": "Сейчас выполняется другое сканирование. Дождитесь его окончания и повторите.",
    "err.503.noStore": "На этом компьютере нет защищённого хранилища ключей (keyring). Задайте ключ переменной окружения ANTHROPIC_API_KEY.",
    "err.503.store": "Системное хранилище ключей отказало. Разблокируйте его или задайте ANTHROPIC_API_KEY.",
    "err.503.shannon": "SHANNON недоступен: он не установлен или не настроен (ARGUS_SHANNON_CMD).",
    "err.503": "LLM-провайдер не настроен на сервере. Выключите LLM или настройте учётные данные.",
    "err.500.state": "Не удалось сохранить настройки в ~/.argus/state.json. Проверьте права на домашнюю папку.",
    "err.500": "Внутренняя ошибка сервера. Подробности в логе argus-api.",
    "err.unexpected": "Неожиданный ответ сервера ({status}).",
    "err.badResponse": "Сервер вернул некорректный ответ.",
  },
};

const state = { lang: DEFAULT_LANG, listeners: new Set() };

function storage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null; // storage blocked (privacy mode, file://): fall back to the default
  }
}

export function normalizeLang(value) {
  return LANGS.includes(value) ? value : DEFAULT_LANG;
}

export function getLang() {
  return state.lang;
}

/** BCP 47 locale for dates and plurals in the current language. */
export function locale(lang = state.lang) {
  return LOCALES[lang] ?? LOCALES[DEFAULT_LANG];
}

/** Read the saved language (default English) without notifying anyone. */
export function loadLang() {
  let saved = null;
  try {
    saved = storage()?.getItem(LANG_KEY) ?? null;
  } catch {
    saved = null;
  }
  state.lang = normalizeLang(saved);
  return state.lang;
}

/** Switch language, persist it and notify the views. Unknown values mean English. */
export function setLang(lang) {
  const next = normalizeLang(lang);
  try {
    storage()?.setItem(LANG_KEY, next);
  } catch {
    // Not persisted; the switch still works for this page.
  }
  if (next === state.lang) return next;
  state.lang = next;
  for (const listener of state.listeners) {
    try {
      listener(next);
    } catch (error) {
      console.error(error);
    }
  }
  return next;
}

/** Called with the new language after every switch. Returns an unsubscribe function. */
export function onLangChange(listener) {
  state.listeners.add(listener);
  return () => state.listeners.delete(listener);
}

function format(text, params) {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (match, name) =>
    Object.prototype.hasOwnProperty.call(params, name) && params[name] !== undefined && params[name] !== null
      ? String(params[name])
      : match);
}

function pick(entry, lang, params) {
  if (entry && typeof entry === "object") {
    const count = Number(params?.count ?? 0);
    let category = "other";
    try {
      category = new Intl.PluralRules(locale(lang)).select(count);
    } catch {
      category = count === 1 ? "one" : "other";
    }
    return entry[category] ?? entry.other;
  }
  return entry;
}

/** Translate `key` in the current language (English, then the key itself, as fallbacks). */
export function t(key, params = null, lang = state.lang) {
  const table = I18N[lang] ?? I18N[DEFAULT_LANG];
  let entry = table[key];
  if (entry === undefined) entry = I18N[DEFAULT_LANG][key];
  if (entry === undefined) return String(key);
  return format(String(pick(entry, lang, params)), params);
}

/** True when `key` exists in the dictionary. */
export function hasKey(key) {
  return Object.prototype.hasOwnProperty.call(I18N[DEFAULT_LANG], key);
}

function parseArgs(text) {
  if (!text) return null;
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" ? value : null;
  } catch {
    return null;
  }
}

/** Set a node's text from a key and remember the key so a language switch re-translates it. */
export function setI18n(node, key, params = null) {
  node.dataset.i18n = key;
  if (params) node.dataset.i18nArgs = JSON.stringify(params);
  else delete node.dataset.i18nArgs;
  node.textContent = t(key, params);
}

/** Re-translate every tagged node under `root` and the document title/lang. */
export function applyTranslations(root = globalThis.document) {
  if (!root) return;
  for (const node of root.querySelectorAll("[data-i18n]")) {
    node.textContent = t(node.dataset.i18n, parseArgs(node.dataset.i18nArgs));
  }
  for (const node of root.querySelectorAll("[data-i18n-placeholder]")) {
    node.setAttribute("placeholder", t(node.dataset.i18nPlaceholder));
  }
  for (const node of root.querySelectorAll("[data-i18n-title]")) {
    node.setAttribute("title", t(node.dataset.i18nTitle));
  }
  for (const node of root.querySelectorAll("[data-i18n-aria-label]")) {
    node.setAttribute("aria-label", t(node.dataset.i18nAriaLabel));
  }
  const doc = root.ownerDocument ?? root;
  if (doc.documentElement) {
    doc.documentElement.lang = state.lang;
    doc.title = t("page.title");
  }
}

/**
 * `{key: label}` whose values are looked up on every read, so code that does
 * `LABELS[value]` always gets the current language.
 */
export function labelMap(prefix, keys) {
  const map = {};
  for (const key of keys) {
    Object.defineProperty(map, key, { enumerable: true, get: () => t(`${prefix}.${key}`) });
  }
  return Object.freeze(map);
}
