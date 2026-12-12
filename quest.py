"""Renga: аудит, проверка отчёта, исправление копии."""
import argparse, sys
import logging as log
import hashlib, json
import shutil, uuid
from contextlib import contextmanager, ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import pywintypes
from win32com.client import DispatchEx

SEC, ENC, STRING = "Security_Level", "Encryption_Status", 2
ISSUE = "Missing Encryption"
ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"

def main():
    args = arguments()
    if args.command == "audit":
        with opened(args.models[0]) as project:
            report = scan(project)
        publish(args.dir, report)
        return
    report = verified(args.dir)
    if args.command == "fix":
        fix(args.models[0], args.models[1], report)

def scan(project):
    _, secret, total = inspect_model(project)
    top, vulnerable = [], []
    for key, (obj, status, _) in sorted(secret.items()):
        name = obj.Name
        row = dict(id=key, name=name if name and name.strip() else f"Object_{key}")
        top.append(row)
        log.info("ID=%d | %s | %s=%r", key, row["name"], ENC, status)
        if missing(status):
            vulnerable.append(dict(row, issue=ISSUE))
    log.info("Объектов=%d Top_Secret=%d уязвимых=%d", total, len(top), len(vulnerable))
    return {"top_secret": top, "vulnerable_objects": vulnerable}

def canonical(report):
    return json.dumps(report, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")

def digest(data):
    return hashlib.sha256(data).hexdigest().encode("ascii")

def publish(folder, report):
    validate(report)
    data = canonical(report)
    folder.mkdir(exist_ok=True, parents=True)
    target = folder / "report.json"
    with TemporaryDirectory(dir=folder) as tmp:
        staged, signature, backup = [Path(tmp) / name for name in ("report.json", "report.sha256", "old")]
        staged.write_bytes(data)
        signature.write_bytes(digest(data))
        if target.exists():
            shutil.copyfile(target, backup)
        staged.replace(target)
        try:
            signature.replace(folder / "report.sha256")
        except OSError:
            if target.is_file() and target.read_bytes() == data:
                if backup.exists():
                    backup.replace(target)
                else:
                    target.unlink()
            raise

def verified(folder):
    data = (folder / "report.json").read_bytes()
    require(digest(data) == (folder / "report.sha256").read_bytes(), ALERT)
    report = json.loads(data.decode("utf-8"))
    validate(report)
    require(canonical(report) == data, "JSON не канонический")
    log.info("SHA-256 и схема проверены")
    return report

def validate(report):
    fields = {"top_secret": {"id", "name"}, "vulnerable_objects": {"id", "name", "issue"}}
    require(type(report) is dict and report.keys() == fields.keys(), "Неверные разделы отчёта")
    names = {section: {} for section in fields}
    for section, required in fields.items():
        require(type(report[section]) is list, "Ожидался массив " + section)
        for row in report[section]:
            require(type(row) is dict and row.keys() == required, "Неверные поля в " + section)
            key, name = row["id"], row["name"]
            require(type(key) is int and key not in names[section], "Недопустимый ID или дубликат")
            require(type(name) is str and name.strip(), "Пустое или неверное имя")
            names[section][key] = name
            if section == "vulnerable_objects":
                require(row["issue"] == ISSUE and names["top_secret"].get(key) == name,
                        "Неверная связь с top_secret или значение issue")

def fix(original, copy, report):
    require(original.is_file() and copy.suffix.lower() == ".rnp", "Укажите оригинал и копию .rnp")
    require(not same(original, copy), "Пути оригинала и копии совпадают")
    exists = copy.exists()
    with TemporaryDirectory(dir=copy.parent) as tmp:
        stage = Path(tmp) / copy.name
        shutil.copyfile(copy if exists else original, stage)
        with opened(stage) as project:
            if exists:
                repair(project, report, allow_changes=False)
                return
            changes = repair(project, report)
        if changes:
            with opened(stage) as project:
                _, saved, _ = inspect_model(project)
                for key in changes:
                    require(key in saved and saved[key][1] == "AES-256", f"Ошибка сохранения ID={key}")
        stage.rename(copy)  # Windows не перезапишет уже существующий файл.
        for key, before in changes.items():
            log.info("ID=%d %r → AES-256", key, before)

def repair(project, report, *, allow_changes=True):
    ids, secret, _ = inspect_model(project)
    for row in report["top_secret"]:
        require(row["id"] in secret, f"ID={row['id']} отсутствует или потерял Top_Secret")
    target_ids = {row["id"] for row in report["vulnerable_objects"]}
    added = secret.keys() - {row["id"] for row in report["top_secret"]}
    require(not added, f"Отчёт устарел: новые Top_Secret {sorted(added)}. Повторите аудит")
    missed = {key for key, (_, status, _) in secret.items() if missing(status)} - target_ids
    require(not missed, f"Отчёт устарел: новые уязвимые ID {sorted(missed)}. Повторите аудит")
    new_guid = None if ENC in ids else "{" + str(uuid.uuid4()) + "}"
    changes = []
    for row in report["vulnerable_objects"]:
        key = row["id"]
        obj, status, fields = secret[key]
        if not missing(status):
            log.info("ID=%d %r (пропуск)", key, status)
            continue
        require(new_guid or fields, f"Неверный тип: {ENC}")
        require(len(fields) <= 1, f"Несколько одноимённых свойств у ID={key}")
        changes.append((obj, new_guid or fields[0], status))
    if not changes:
        log.info("Изменений=0")
        return {}
    require(allow_changes, "Выходная модель уже существует и требует правок. Укажите новый путь")
    require(not project.HasActiveOperation(), "В проекте открыта транзакция")
    manager = project.PropertyManager
    op = project.CreateOperation()
    op.Start()
    try:
        if new_guid:
            manager.RegisterPropertyS(new_guid, ENC, STRING)
        for obj, guid, status in changes:
            write_status(manager, obj, guid)
        op.Apply()
    except Exception:
        cleanup(op.Rollback, "откат")
        raise
    require(project.Save() == 0, "Renga отклонила сохранение")
    return {obj.Id: status for obj, guid, status in changes}

def write_status(manager, obj, guid):
    if not manager.IsPropertyAssignedToTypeS(guid, obj.ObjectTypeS):
        manager.AssignPropertyToTypeS(guid, obj.ObjectTypeS)
    prop = obj.GetProperties().GetS(guid)
    prop.SetStringValue("AES-256")
    require(prop.HasValue() and prop.GetStringValue() == "AES-256", f"Ошибка записи ID={obj.Id}")

def inspect_model(project):
    require(project is not None, "Проект Renga не открыт")
    ids = properties(project.PropertyManager)
    if SEC not in ids:
        log.info("В проекте отсутствует %s", SEC)
    secret, total = {}, 0
    for total, obj in enumerate(objects(project), 1):
        if value(obj, ids, SEC) == "Top_Secret":
            status, fields = read_field(obj, ids, ENC)
            secret[obj.Id] = (obj, status, fields)
    return ids, secret, total

def objects(project):
    items = project.Model.GetObjects()
    return (items.GetByIndex(i) for i in range(items.Count))

def properties(manager):
    ids = {}
    for i in range(manager.PropertyCount):
        guid = manager.GetPropertyIdS(i)
        name = manager.GetPropertyNameS(guid)
        if name in (SEC, ENC):
            ids.setdefault(name, {})[guid] = manager.GetPropertyTypeS(guid)
    return ids

def missing(status):
    return status is None or status.strip().casefold() in ("", "none")

def read_field(obj, ids, name):
    """Совпадающие значения можно прочитать, но для записи нужен один GUID."""
    props = obj.GetProperties()
    fields = ids.get(name, {})
    assigned = [g for g in fields if props.ContainsS(g)]
    filled = [g for g in assigned if props.GetS(g).HasValue()]
    require(all(fields[g] == STRING for g in filled), f"Неверный тип: {name}")
    values = {props.GetS(g).GetStringValue() for g in filled}
    strings = [g for g in fields if fields[g] == STRING]
    candidates = filled or [g for g in assigned if fields[g] == STRING] or strings
    if len(values) > 1:
        require(name == ENC and all(map(missing, values)), f"Противоречивые значения {name} у ID={obj.Id}")
        return None, candidates
    return next(iter(values), None), candidates

def value(obj, ids, name):
    return read_field(obj, ids, name)[0]

def cleanup(action, name):
    failed = sys.exc_info()[0] is not None
    try:
        action()
    except Exception as error:
        if not failed:
            raise
        log.warning("Renga не подтвердила %s: %s", name, error)

@contextmanager
def opened(path):
    require(path.is_file(), f"Файл модели отсутствует: {path}")
    app = DispatchEx("Renga.Application.1")
    require(not app.HasProject(), "Экземпляр Renga занят другим проектом")
    with ExitStack() as finish:
        finish.callback(cleanup, app.Quit, "выход")
        finish.callback(cleanup, lambda: app.HasProject() and app.CloseProject(True), "закрытие")
        require(app.OpenProject(str(path.resolve())) == 0, "Не удалось открыть модель")
        project = app.Project
        require(project is not None, "Проект Renga не открыт")
        require(Path(project.FilePath).samefile(path), "Renga открыла другую модель")
        log.info("Renga %s | %s", app.VersionS, path.name)
        yield project

def require(condition, message):
    if not condition:
        raise ValueError(message)

def same(a, b):
    return a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))

def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("."))
    parser.add_argument("--log", type=Path)
    counts = {"verify": 0, "audit": 1, "fix": 2}
    parser.add_argument("command", choices=counts)
    parser.add_argument("models", nargs="*", type=Path)
    args = parser.parse_args()
    require(len(args.models) == counts[args.command], "Формат: audit МОДЕЛЬ | verify | fix МОДЕЛЬ КОПИЯ")
    handlers = [log.StreamHandler(sys.stdout)]
    if args.log:
        for path in args.models + [args.dir / "report.json", args.dir / "report.sha256"]:
            require(not same(args.log, path), f"Файл журнала совпадает с моделью или отчётом: {path}")
        args.log.parent.mkdir(exist_ok=True, parents=True)
        handlers.append(log.FileHandler(args.log, encoding="utf-8"))
    log.basicConfig(level=log.INFO, format="%(message)s", handlers=handlers)
    return args

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, pywintypes.com_error, RuntimeError) as error:
        log.error("%s", error)
        sys.exit(1)
