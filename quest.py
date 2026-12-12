"""Проверка свойств безопасности в Renga. Оригинал модели не меняется."""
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

SEC, ENC = "Security_Level", "Encryption_Status"
STRING = 2  # Тип строкового свойства Renga
ISSUE = "Missing Encryption"
ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"
log = logging.getLogger("quest")

def main():
    args = arguments()
    if args.command == "audit":
        with opened(args.model) as project:
            report = scan(project)
        publish(args.dir, report)
    elif args.command == "verify":
        verified(args.dir)
    else:  # fix: сначала проверяем отчёт, только потом открываем копию
        report = verified(args.dir)
        fix(args.model, args.copy, report)

# 1. Аудит: выбираем секретные объекты, затем выделяем среди них проблемные.
def missing(status):
    return status is None or status.strip().casefold() in ("", "none")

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
        row = {"id": obj.Id, "name": name if name and name.strip() else f"Object_{obj.Id}"}
        top.append(row)
        status = value(obj, ids, ENC)
        log.info("ID=%d | %s | %s=%r", obj.Id, row["name"], ENC, status)
        if missing(status):
            vulnerable.append(dict(row, issue=ISSUE))
    for rows in (top, vulnerable):
        rows.sort(key=lambda row: row["id"])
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
        staged = Path(tmp) / "report.json"
        signature = Path(tmp) / "report.sha256"
        backup = Path(tmp) / "previous.json"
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

# 2. Проверка: важны и исходные байты, и смысл разобранного JSON.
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
    secret = {}
    for section, required in fields.items():
        require(type(report[section]) is list, "Ожидался массив " + section)
        seen = set()
        for row in report[section]:
            require(type(row) is dict and row.keys() == required, "Неверные поля в " + section)
            key, name = row["id"], row["name"]
            require(type(key) is int and key not in seen, "Недопустимый ID или дубликат")
            require(type(name) is str and name.strip(), "Пустое или неверное имя")
            seen.add(key)
            if section == "top_secret":
                secret[key] = name
            elif row["issue"] != ISSUE or secret.get(key) != name:
                raise ValueError("Неверная связь с top_secret или значение issue")

# 3. Исправление: работаем во временной папке, публикуем только проверенную копию.
def fix(original, copy, report):
    if not original.is_file() or copy.suffix.lower() != ".rnp":
        raise ValueError("Укажите оригинал и путь копии .rnp")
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
            check_saved(stage, changes)
        stage.rename(copy)  # На Windows не заменяет внезапно появившийся файл.
        for key, before in changes:
            log.info("ID=%d %r → AES-256", key, before)

def plan(project, report):
    ids = properties(project.PropertyManager)
    by_id = {obj.Id: obj for obj in objects(project)}
    for row in report["top_secret"]:
        obj = by_id.get(row["id"])
        if obj is None or value(obj, ids, SEC) != "Top_Secret":
            raise ValueError(f"ID={row['id']} отсутствует или потерял Top_Secret")
    fields = [g for g, kind in ids.get(ENC, {}).items() if kind == STRING]
    new_guid = None if ENC in ids else "{" + str(uuid.uuid4()) + "}"
    changes = []
    for row in report["vulnerable_objects"]:
        obj = by_id[row["id"]]
        before = value(obj, ids, ENC)
        if not missing(before):
            log.info("ID=%d %r → %r (пропуск)", obj.Id, before, before)
            continue
        if not new_guid and not fields:
            raise ValueError(f"Неверный тип: {ENC}")
        guid = new_guid or resolve(obj, fields, writing=True)
        changes.append((obj, guid, before))
    return changes, new_guid

def repair(project, report, *, allow_changes=True):
    require(project is not None, "Проект Renga не открыт")
    changes, new_guid = plan(project, report)
    if not changes:
        log.info("Изменений=0")
        return []
    if not allow_changes:
        raise ValueError("Выходная модель уже существует и требует правок. Укажите новый путь для исправленной копии")
    require(not project.HasActiveOperation(), "В проекте открыта транзакция")
    manager = project.PropertyManager
    op = project.CreateOperation()
    op.Start()
    try:
        if new_guid:
            manager.RegisterPropertyS(new_guid, ENC, STRING)
        for obj, guid, before in changes:
            write_status(manager, obj, guid)
        op.Apply()
    except Exception:
        op.Rollback()
        raise
    require(project.Save() == 0, "Renga отклонила сохранение")
    return [(obj.Id, before) for obj, guid, before in changes]

def write_status(manager, obj, guid):
    if not manager.IsPropertyAssignedToTypeS(guid, obj.ObjectTypeS):
        manager.AssignPropertyToTypeS(guid, obj.ObjectTypeS)
    prop = obj.GetProperties().GetS(guid)
    prop.SetStringValue("AES-256")
    require(prop.HasValue() and prop.GetStringValue() == "AES-256", f"Ошибка записи ID={obj.Id}")

def check_saved(path, changes):
    with opened(path) as project:
        ids = properties(project.PropertyManager)
        saved = {obj.Id: obj for obj in objects(project)}
        for key, before in changes:
            if key not in saved or value(saved[key], ids, ENC) != "AES-256":
                raise ValueError(f"Проверка сохранённой копии не прошла: ID={key}")

# Доступ к Renga. У объекта могут быть разные GUID с одним именем.
def objects(project):
    collection = project.Model.GetObjects()
    for i in range(collection.Count):
        yield collection.GetByIndex(i)

def properties(manager):
    ids = {}
    for i in range(manager.PropertyCount):
        guid = manager.GetPropertyIdS(i)
        name = manager.GetPropertyNameS(guid)
        if name in (SEC, ENC):
            ids.setdefault(name, {})[guid] = manager.GetPropertyTypeS(guid)
    return ids

def resolve(obj, candidates, writing=False):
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
    if guid is None:
        return None
    require(fields[guid] == STRING, f"Неверный тип: {name}")
    return obj.GetProperties().GetS(guid).GetStringValue()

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
        failed = sys.exc_info()[0] is not None
        try:
            close_owned(app)
        except Exception as error:
            if not failed:
                raise
            log.warning("Ошибка закрытия Renga: %s", error)

def close_owned(app):
    try:
        if app.HasProject():
            app.CloseProject(True)
    finally:
        app.Quit()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def same(a, b):
    return a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))

def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("."))
    parser.add_argument("--log", type=Path)
    parser.set_defaults(model=None, copy=None)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("audit").add_argument("model", type=Path)
    sub.add_parser("verify")
    fix_cmd = sub.add_parser("fix")
    fix_cmd.add_argument("model", type=Path)
    fix_cmd.add_argument("copy", type=Path)
    args = parser.parse_args()
    handlers = [logging.StreamHandler(sys.stdout)]
    if args.log:
        for path in [args.model, args.copy, args.dir / "report.json", args.dir / "report.sha256"]:
            if path and same(args.log, path):
                raise ValueError(f"Файл журнала совпадает с моделью или отчётом: {path}")
        handlers.append(logging.FileHandler(args.log, encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=handlers)
    return args

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, pywintypes.com_error, RuntimeError) as error:
        log.error("%s", error)
        sys.exit(1)
