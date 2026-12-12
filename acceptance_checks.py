"""Приёмка Security Quest: пользовательские модели не открываются, только временные копии."""
import argparse
import hashlib
import json
import logging
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

import quest as q

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger("acceptance")


def check(ok, reason):
    if not ok:
        raise AssertionError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cli(sandbox, *args, exit_code, contains=""):
    result = subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(ROOT / "quest.py"),
         "--dir", ".", *map(str, args)],
        cwd=sandbox, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        encoding="utf-8", timeout=120, check=False)
    text = result.stdout.strip().replace(str(sandbox), "<tmp>")
    check(result.returncode == exit_code and contains in text and "Traceback" not in text,
          f"{args[0]}: exit={result.returncode} {text}")
    LOG.info("%s: exit=%d, %s", args[0], result.returncode, text)
    return text


def negative_cases(folder, source, copy):
    data = (ROOT / "report.json").read_bytes()
    signature = (ROOT / "report.sha256").read_bytes()
    report, digest = folder / "report.json", folder / "report.sha256"
    initial = sha(source)
    cli(folder, "verify", exit_code=1, contains="report.json")
    cli(folder, "audit", folder / "missing.rnp", exit_code=1, contains="missing.rnp")
    report.write_bytes(data)
    cli(folder, "verify", exit_code=1, contains="report.sha256")
    changed = json.loads(data)
    changed["top_secret"][-1]["name"] += "!"
    for label, raw, original_hash, error in [
        ("подмена значения", q.canonical(changed), True, q.ALERT),
        ("один пробел", data + b" ", True, q.ALERT),
        ("битый JSON + верный SHA", b"{", False, "line 1"),
        ("схема + верный SHA", b"{}", False, "раздел"),
        ("лишний пробел + верный SHA", data + b" ", False, "канонич"),
    ]:
        LOG.info("Тест: %s", label)
        report.write_bytes(raw)
        digest.write_bytes(signature if original_hash else sha(report).encode("ascii"))
        for args in [("verify",), ("fix", source, copy)]:
            out = cli(folder, *args, exit_code=1, contains=error)
            if original_hash:
                check(q.ALERT in out.splitlines(), "Неверная строка SECURITY ALERT")
            check(not copy.exists() and sha(source) == initial, "Отказ затронул модель")
    report.write_bytes(data)
    digest.write_bytes(signature)
    cli(folder, "verify", exit_code=0)
    LOG.info("PASS: отказы не изменили исходник и не создали результат")


def snapshot(project):
    ids = q.properties(project.PropertyManager)
    return {obj.Id: (q.value(obj, ids, q.SEC), q.value(obj, ids, q.ENC))
            for obj in q.objects(project)}


class InjectedError(RuntimeError):
    """Искусственная ошибка Python, не ошибка COM."""


def closed_project_case():
    app = q.DispatchEx("Renga.Application.1")
    check(not app.HasProject(), "Этот экземпляр Renga занят, проверка остановлена")
    try:
        # Реальное отсутствие проекта; за пределы редактора передаём None.
        current = app.Project if app.HasProject() else None
        check(current is None, "В редакторе открылся проект")
        for fn, args in [(q.scan, (current,)), (q.repair, (current, q.verified(ROOT)))]:
            try:
                fn(*args)
            except ValueError as exc:
                check("проект" in str(exc).casefold(), "Нет диагностики проекта")
                LOG.info("PASS: Renga %s без проекта, %s: %s", app.VersionS, fn.__name__, exc)
            else:
                raise AssertionError("Ожидался отказ без проекта")
    finally:
        if not app.HasProject():
            app.Quit()


def rollback_case(folder, source, copy):
    report = q.verified(folder)
    first, second = [row["id"] for row in report["vulnerable_objects"]]
    real_repair, real_write = q.repair, q.write_status
    observed = []

    def monitored_repair(project, incoming):
        baseline = snapshot(project)
        check(q.scan(project) == incoming, "Модель не соответствует исходному отчёту")

        def stop_before_second(manager, obj, guid):
            if obj.Id == second:
                during = snapshot(project)
                check(project.HasActiveOperation(), "Нет активной транзакции")
                check(during[first][1] == "AES-256" and during[second] == baseline[second],
                      "Не подтверждена ровно одна запись перед исключением")
                LOG.info("Renga до сбоя: ID=%d %r → %r, ID=%d ещё %r; транзакция активна",
                         first, baseline[first][1], during[first][1], second, during[second][1])
                raise InjectedError("Тест: сбой перед записью второго объекта")
            return real_write(manager, obj, guid)

        try:
            with patch.object(q, "write_status", stop_before_second):
                return real_repair(project, incoming)
        except InjectedError:
            check(not project.HasActiveOperation(), "Транзакция осталась открыта")
            restored = snapshot(project)
            check(restored == baseline, "После Rollback осталось изменение")
            observed.append(restored)
            LOG.info("Renga в той же сессии: ID=%d снова %r; совпали оба поля %d объектов",
                     first, restored[first][1], len(restored))
            raise

    original = sha(source)
    with patch.object(q, "repair", monitored_repair):
        try:
            q.fix(source, copy, report)
        except InjectedError as exc:
            LOG.info("%s", exc)
        else:
            raise AssertionError("Сбой не был воспроизведён")
    check(len(observed) == 1 and not copy.exists() and sha(source) == original,
          "Нарушена изоляция результата")
    LOG.info("PASS: реальный Rollback; частичный результат не опубликован")


def positive_cycle(folder, source, copy):
    """Аудит и исправление с повторным открытием, без записи в зачётные файлы."""
    before, after = folder / "before", folder / "after"
    before.mkdir()
    after.mkdir()
    initial_hash = sha(source)
    LOG.info("Полный цикл на отдельной копии модели")
    cli(before, "audit", source, exit_code=0)
    cli(before, "verify", exit_code=0)
    initial = q.verified(before)
    check(initial == q.verified(ROOT), "Стартовый аудит расходится с зачётным")
    check(len(initial["top_secret"]) == 4 and len(initial["vulnerable_objects"]) == 2,
          "Нет ожидаемых 4/2 на стартовой модели")
    with q.opened(source) as project:
        baseline = snapshot(project)
    expected = baseline.copy()
    for row in initial["vulnerable_objects"]:
        key = row["id"]
        expected[key] = (baseline[key][0], "AES-256")
    existing = folder / "already-there.rnp"
    shutil.copyfile(source, existing)
    existing_hash = sha(existing)
    cli(before, "fix", source, existing, exit_code=1, contains="Выходная модель уже существует")
    check(sha(existing) == existing_hash and sha(source) == initial_hash,
          "Отказ изменил существующий файл или исходник")
    LOG.info("PASS: существующий выходной файл с неисправленными объектами не перезаписан")
    cli(before, "fix", source, copy, exit_code=0)
    fixed_hash = sha(copy)
    with q.opened(copy) as project:
        actual = snapshot(project)
    check(actual == expected, "Объекты или их значения после изменения не совпали с ожидаемыми")
    LOG.info("PASS: сверены ID и оба поля всех %d объектов; изменены только цели из отчёта", len(actual))
    cli(before, "fix", source, copy, exit_code=0, contains="Изменений=0")
    check(sha(copy) == fixed_hash, "Повторный запуск изменил файл")
    cli(after, "audit", copy, exit_code=0)
    cli(after, "verify", exit_code=0)
    final = q.verified(after)
    check(final["top_secret"] == initial["top_secret"] and not final["vulnerable_objects"],
          "Результат не соответствует 4/0")
    check(sha(source) == initial_hash, "Исходная копия изменилась")
    LOG.info("PASS: 4/2 → 4/0, повтор без записи, исходный файл не изменён")


def basic_cases():
    for text in [None, "", "   ", "None", "nOnE", " NoNe "]:
        check(q.missing(text), f"Пропуск {text!r}")
    check(not q.missing("AES-128"), "Ошибка обработки непустого значения")
    LOG.info("PASS: функция missing: None, пустая строка, пробелы, смешанный регистр, AES-128")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    args = parser.parse_args()
    protected = [args.model, ROOT / "report.json", ROOT / "report.sha256"]
    before = list(map(sha, protected))
    LOG.info("SHA-256 исходной модели=%s; quest.py=%s", before[0], sha(ROOT / "quest.py"))
    basic_cases()
    with tempfile.TemporaryDirectory(prefix="quest-acceptance-") as tmp:
        folder = Path(tmp)
        source, copy = folder / "initial.rnp", folder / "result.rnp"
        shutil.copyfile(args.model, source)
        negative_cases(folder, source, copy)
        rollback_case(folder, source, copy)
        closed_project_case()
        positive_cycle(folder, source, copy)
    check(list(map(sha, protected)) == before, "Изменились исходные файлы")
    LOG.info("PASS: хеши исходной модели и отчётной пары совпадают с исходными")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    main()
