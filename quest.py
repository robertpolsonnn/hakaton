"""Аудит свойств модели Renga, проверка отчёта и исправление копии."""
import argparse
import hashlib
import json
import logging
import shutil
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import pywintypes
from win32com.client import DispatchEx

ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"
ISSUE = "Missing Encryption"
SEC, ENC = "Security_Level", "Encryption_Status"
FIELDS = {"top_secret": {"id", "name"}, "vulnerable_objects": {"id", "name", "issue"}}
log = logging.getLogger("quest")

def require(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(report):
    return json.dumps(report, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")

def digest(data):
    return hashlib.sha256(data).hexdigest().encode("ascii")

def validate(report):
    require(type(report) is dict and report.keys() == FIELDS.keys(), "Неверные разделы отчёта")
    secret = {}
    for section, fields in FIELDS.items():
        require(type(report[section]) is list, "Ожидался массив " + section)
        seen = secret if section == "top_secret" else {}
        for row in report[section]:
            require(type(row) is dict and row.keys() == fields, "Неверные поля в " + section)
            key, name = row["id"], row["name"]
            require(type(key) is int and key not in seen, "Недопустимый ID или дубликат")
            require(type(name) is str and name.strip(), "Пустое или неверное имя")
            seen[key] = name
            if section == "vulnerable_objects":
                require(row["issue"] == ISSUE and secret.get(key) == name,
                        "Неверная связь с top_secret или значение issue")

def verified(folder):
    data = (folder / "report.json").read_bytes()
    require(digest(data) == (folder / "report.sha256").read_bytes(), ALERT)
    report = json.loads(data.decode("utf-8"))
    validate(report)
    require(canonical(report) == data, "JSON не канонический")
    return report

def publish(folder, report):
    validate(report)
    data = canonical(report)
    folder.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        for name, raw in [("report.json", data), ("report.sha256", digest(data))]:
            stage = Path(tmp) / name
            stage.write_bytes(raw)
            stage.replace(folder / name)

@contextmanager
def opened(path):
    require(path.is_file(), f"Файл модели отсутствует: {path}")
    app = DispatchEx("Renga.Application.1")
    require(not app.HasProject(), "Экземпляр Renga занят другим проектом")
    try:
        require(app.OpenProject(str(path.resolve())) == 0, "Не удалось открыть модель")
        project = app.Project
        require(project is not None, "Проект Renga не открыт")
        require(Path(project.FilePath).samefile(path), "Renga открыла другую модель")
        log.info("Renga %s | %s", app.VersionS, path.name)
        yield project
    finally:
        if app.HasProject():
            app.CloseProject(True)
        app.Quit()

def properties(manager):
    ids = {}
    for index in range(manager.PropertyCount):
        guid = manager.GetPropertyIdS(index)
        name = manager.GetPropertyNameS(guid)
        if name in (SEC, ENC):
            ids.setdefault(name, {})[guid] = manager.GetPropertyTypeS(guid)
    return ids

def resolve(obj, candidates, writing=False):
    """Имена могут повторяться. Читаем заполненное поле; для записи нужен один GUID."""
    props = obj.GetProperties()
    assigned = [g for g in candidates if props.ContainsS(g)]
    choices = [g for g in assigned if props.GetS(g).HasValue()]
    if writing and not choices:
        choices = assigned or candidates
    require(len(choices) <= 1, f"Несколько одноимённых свойств у ID={obj.Id}")
    return choices[0] if choices else None

def value(obj, ids, name):
    fields = ids.get(name, {})
    guid = resolve(obj, list(fields))
    if guid is not None:
        require(fields[guid] == 2, f"Неверный тип: {name}")
        return obj.GetProperties().GetS(guid).GetStringValue()

def missing(value):
    return value is None or value.strip().casefold() in ("", "none")

def objects(project):
    collection = project.Model.GetObjects()
    return (collection.GetByIndex(i) for i in range(collection.Count))

def scan(project):
    require(project is not None, "Проект Renga не открыт")
    ids = properties(project.PropertyManager)
    if SEC not in ids:
        log.info("В проекте отсутствует %s", SEC)
    top, vulnerable = [], []
    total = 0
    for total, obj in enumerate(objects(project), 1):
        if value(obj, ids, SEC) != "Top_Secret":
            continue
        name = obj.Name
        row = dict(id=obj.Id, name=name if name and name.strip() else f"Object_{obj.Id}")
        top.append(row)
        status = value(obj, ids, ENC)
        log.info("ID=%d | %s | %s=%r", obj.Id, row["name"], ENC, status)
        if missing(status):
            vulnerable.append(dict(row, issue=ISSUE))
    log.info("Объектов=%d Top_Secret=%d уязвимых=%d", total, len(top), len(vulnerable))
    for rows in (top, vulnerable):
        rows.sort(key=lambda row: row["id"])
    return {"top_secret": top, "vulnerable_objects": vulnerable}

def repair(project, report, *, allow_changes=True):
    require(project is not None, "Проект Renga не открыт")
    manager = project.PropertyManager
    ids = properties(manager)
    by_id = {obj.Id: obj for obj in objects(project)}
    for row in report["top_secret"]:
        obj = by_id.get(row["id"])
        require(obj is not None and value(obj, ids, SEC) == "Top_Secret",
                f"ID={row['id']} отсутствует или потерял Top_Secret")
    changes = {}
    for row in report["vulnerable_objects"]:
        key = row["id"]
        before = value(by_id[key], ids, ENC)
        if missing(before):
            changes[key] = before
        else:
            log.info("ID=%d %r → %r (пропуск)", key, before, before)
    if not changes:
        log.info("Изменений=0")
        return []
    require(allow_changes, "Выходная модель уже существует и требует правок. "
                           "Укажите новый путь для исправленной копии")
    candidates = [g for g, kind in ids.get(ENC, {}).items() if kind == 2]
    require(ENC not in ids or candidates, f"Неверный тип: {ENC}")
    require(not project.HasActiveOperation(), "В проекте открыта транзакция")
    op = project.CreateOperation()
    op.Start()
    try:
        if not candidates:
            guid = "{" + str(uuid.uuid4()) + "}"
            manager.RegisterPropertyS(guid, ENC, 2)
            candidates.append(guid)
        for key in changes:
            obj = by_id[key]
            guid = resolve(obj, candidates, writing=True)
            if not manager.IsPropertyAssignedToTypeS(guid, obj.ObjectTypeS):
                manager.AssignPropertyToTypeS(guid, obj.ObjectTypeS)
            prop = obj.GetProperties().GetS(guid)
            prop.SetStringValue("AES-256")
            require(prop.HasValue() and prop.GetStringValue() == "AES-256", f"Ошибка записи ID={key}")
        op.Apply()
    except Exception:
        op.Rollback()
        raise
    require(project.Save() == 0, "Renga отклонила сохранение")
    return list(changes.items())

def same(a, b):
    return a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))

def fix(original, copy, report):
    require(original.is_file() and copy.suffix.lower() == ".rnp", "Укажите оригинал и путь копии .rnp")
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
                ids = properties(project.PropertyManager)
                saved = {obj.Id: obj for obj in objects(project)}
                for key, before in changes:
                    require(key in saved and value(saved[key], ids, ENC) == "AES-256",
                            f"Проверка сохранённой копии не прошла: ID={key}")
        stage.rename(copy)  # Windows не заменит файл, появившийся во время проверки.
        for key, before in changes:
            log.info("ID=%d %r → AES-256", key, before)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("."))
    parser.add_argument("--log", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("audit").add_argument("models", nargs=1, type=Path, metavar="model")
    sub.add_parser("verify").set_defaults(models=[])
    sub.add_parser("fix").add_argument("models", nargs=2, type=Path, metavar="model",
                                           help="сначала оригинал, затем исправленная копия")
    args = parser.parse_args()
    try:
        handlers = [logging.StreamHandler(sys.stdout)]
        if args.log:
            files = [args.dir / "report.json", args.dir / "report.sha256"]
            for path in files + args.models:
                require(not same(args.log, path), f"Файл журнала совпадает с моделью или отчётом: {path}")
            handlers.append(logging.FileHandler(args.log, encoding="utf-8"))
        logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=handlers)
        if args.command == "audit":
            with opened(args.models[0]) as project:
                report = scan(project)
            publish(args.dir, report)
        else:
            report = verified(args.dir)
            log.info("SHA-256 и схема проверены")
            if args.command == "fix":
                fix(*args.models, report)
        return 0
    except (ValueError, OSError, pywintypes.com_error, RuntimeError) as error:
        log.error("%s", error)
        return 1

if __name__ == "__main__":
    sys.exit(main())
