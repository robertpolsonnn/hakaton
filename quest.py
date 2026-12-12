import argparse
import hashlib
import json
import logging
import os
from contextlib import contextmanager
from pathlib import Path
import shutil
import sys
import tempfile
import uuid

import pywintypes
from win32com.client import DispatchEx

ALERT = "[SECURITY ALERT] Отчет был скомпрометирован!"
ISSUE = "Missing Encryption"
SEC, ENC = "Security_Level", "Encryption_Status"
log = logging.getLogger("quest")


def canonical(report):
    return json.dumps(report, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def validate(report):
    sections = {"top_secret", "vulnerable_objects"}
    if type(report) is not dict or set(report) != sections:
        raise ValueError("Неверные разделы отчёта")
    secret = {}
    for section in ("top_secret", "vulnerable_objects"):
        rows = report[section]
        if type(rows) is not list:
            raise ValueError("Ожидался массив " + section)
        seen = set()
        vulnerable = section == "vulnerable_objects"
        fields = {"id", "name", "issue"} if vulnerable else {"id", "name"}
        for row in rows:
            if type(row) is not dict or set(row) != fields:
                raise ValueError("Неверные поля в " + section)
            i, name = row["id"], row["name"]
            if type(i) is not int or i in seen or type(name) is not str or not name.strip():
                raise ValueError("Недопустимый ID, дубликат или пустое имя")
            seen.add(i)
            if vulnerable:
                if row["issue"] != ISSUE or secret.get(i) != name:
                    raise ValueError("Неверная связь с top_secret или значение issue")
            else:
                secret[i] = name


def verified(folder):
    data = (folder / "report.json").read_bytes()
    if hashlib.sha256(data).hexdigest().encode("ascii") != (folder / "report.sha256").read_bytes():
        raise ValueError(ALERT)
    report = json.loads(data.decode("utf-8"))
    validate(report)
    if canonical(report) != data:
        raise ValueError("JSON не канонический")
    return report


def publish(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


@contextmanager
def opened(path):
    if not path.is_file():
        raise ValueError(f"Файл модели отсутствует: {path}")
    app = DispatchEx("Renga.Application.1")
    if app.HasProject():
        raise ValueError("Экземпляр Renga занят другим проектом")
    try:
        if app.OpenProject(str(path.resolve())) != 0 or app.Project is None:
            raise ValueError("Не удалось открыть модель")
        project = app.Project
        if not Path(project.FilePath).samefile(path):
            raise ValueError("Renga открыла другую модель")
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
            if manager.GetPropertyTypeS(guid) != 2:
                raise ValueError(f"Неверный тип: {name}")
            ids.setdefault(name, []).append(guid)
    return ids


def read(obj, guid):
    props = obj.GetProperties()
    if guid is None or not props.ContainsS(guid):
        return None
    prop = props.GetS(guid)
    return prop.GetStringValue() if prop.HasValue() else None


def resolve(obj, candidates, writing=False):
    props = obj.GetProperties()
    assigned = [g for g in candidates if props.ContainsS(g)]
    populated = [g for g in assigned if props.GetS(g).HasValue()]
    choices = populated or assigned or (candidates if writing else [])
    if len(choices) > 1:
        if populated or writing:
            raise ValueError(f"Несколько одноимённых свойств у ID={obj.Id}")
        return None
    return choices[0] if choices else None


def value(obj, ids, name):
    return read(obj, resolve(obj, ids.get(name, [])))


def missing(value):
    return value is None or value.strip().casefold() in ("", "none")


def objects(project):
    collection = project.Model.GetObjects()
    for index in range(collection.Count):
        yield collection.GetByIndex(index)


def scan(project):
    if project is None:
        raise ValueError("Проект Renga не открыт")
    ids = properties(project.PropertyManager)
    top, vulnerable = [], []
    total = 0
    for obj in objects(project):
        total += 1
        if value(obj, ids, SEC) != "Top_Secret":
            continue
        name = obj.Name
        row = dict(id=obj.Id, name=name if name and name.strip() else f"Object_{obj.Id}")
        top.append(row)
        status = value(obj, ids, ENC)
        log.info("ID=%d | %s | %s=%r", obj.Id, row["name"], ENC, status)
        if missing(status):
            vulnerable.append(dict(row, issue=ISSUE))
    if SEC not in ids:
        log.info("В проекте отсутствует %s", SEC)
    log.info("Объектов=%d Top_Secret=%d уязвимых=%d", total, len(top), len(vulnerable))
    return {key: sorted(rows, key=lambda row: row["id"]) for key, rows in
            (("top_secret", top), ("vulnerable_objects", vulnerable))}


def repair(project, report, *, allow_changes=True):
    if project is None:
        raise ValueError("Проект Renga не открыт")
    manager = project.PropertyManager
    ids = properties(manager)
    by_id = {obj.Id: obj for obj in objects(project)}
    for row in report["top_secret"]:
        obj = by_id.get(row["id"])
        if obj is None or value(obj, ids, SEC) != "Top_Secret":
            raise ValueError(f"ID={row['id']} отсутствует или потерял Top_Secret")
    changes = []
    for row in report["vulnerable_objects"]:
        obj = by_id[row["id"]]
        before = value(obj, ids, ENC)
        if missing(before):
            changes.append((obj, before))
        else:
            log.info("ID=%d %r → %r (пропуск)", obj.Id, before, before)
    if not changes:
        log.info("Изменений=0")
        return []
    if not allow_changes:
        raise ValueError("Выходная модель уже существует и требует правок. Укажите новый путь для исправленной копии")
    if project.HasActiveOperation():
        raise ValueError("В проекте открыта транзакция")
    op = project.CreateOperation()
    op.Start()
    try:
        if ENC not in ids:
            guid = "{" + str(uuid.uuid4()) + "}"
            manager.RegisterPropertyS(guid, ENC, 2)
            ids[ENC] = [guid]
        for obj, before in changes:
            guid = resolve(obj, ids[ENC], writing=True)
            if not manager.IsPropertyAssignedToTypeS(guid, obj.ObjectTypeS):
                manager.AssignPropertyToTypeS(guid, obj.ObjectTypeS)
            obj.GetProperties().GetS(guid).SetStringValue("AES-256")
            if read(obj, guid) != "AES-256":
                raise ValueError(f"Ошибка записи ID={obj.Id}")
        op.Apply()
    except Exception:
        op.Rollback()
        raise
    if project.Save() != 0:
        raise ValueError("Renga отклонила сохранение")
    return [(obj.Id, before) for obj, before in changes]


def fix(original, copy, report):
    if not original.is_file() or copy.suffix.lower() != ".rnp":
        raise ValueError("Укажите оригинал и путь копии .rnp")
    if copy.resolve() == original.resolve() or (copy.exists() and copy.samefile(original)):
        raise ValueError("Пути оригинала и копии совпадают")
    already_exists = copy.exists()
    source = copy if already_exists else original
    with tempfile.TemporaryDirectory(dir=copy.parent) as tmp:
        stage = Path(tmp) / copy.name
        shutil.copyfile(source, stage)
        with opened(stage) as project:
            if already_exists:
                repair(project, report, allow_changes=False)
                return
            changes = repair(project, report)
        if changes:
            with opened(stage) as project:
                ids = properties(project.PropertyManager)
                targets = {i for i, _ in changes}
                values = {obj.Id: value(obj, ids, ENC) for obj in objects(project)
                          if obj.Id in targets}
                if any(values.get(i) != "AES-256" for i, _ in changes):
                    raise ValueError("Проверка сохранённой копии не прошла")
        # На Windows rename не перезаписывает появившийся параллельно файл.
        os.rename(stage, copy)
        for i, before in changes:
            log.info("ID=%d %r → AES-256", i, before)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", type=Path, default=Path("."))
    parser.add_argument("--log", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("audit").add_argument("model", type=Path)
    sub.add_parser("verify")
    cmd = sub.add_parser("fix")
    cmd.add_argument("original", type=Path)
    cmd.add_argument("copy", type=Path)
    args = parser.parse_args()
    try:
        handlers = [logging.StreamHandler(sys.stdout)]
        if args.log:
            protected = [args.dir / "report.json", args.dir / "report.sha256"]
            if args.command == "audit":
                protected.append(args.model)
            elif args.command == "fix":
                protected.extend([args.original, args.copy])
            for path in protected:
                if (args.log.resolve() == path.resolve() or
                        (args.log.exists() and path.exists() and args.log.samefile(path))):
                    raise ValueError(f"Файл журнала совпадает с моделью или отчётом: {path}")
            handlers.append(logging.FileHandler(args.log, encoding="utf-8"))
        logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=handlers)
        if args.command == "audit":
            with opened(args.model) as project:
                report = scan(project)
            validate(report)
            data = canonical(report)
            args.dir.mkdir(exist_ok=True, parents=True)
            publish(args.dir / "report.json", data)
            publish(args.dir / "report.sha256", hashlib.sha256(data).hexdigest().encode("ascii"))
        else:
            report = verified(args.dir)
            log.info("SHA-256 и схема проверены")
            if args.command == "fix":
                fix(args.original, args.copy, report)
        return 0
    except (ValueError, OSError, pywintypes.com_error, RuntimeError) as error:
        log.error("%s", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
