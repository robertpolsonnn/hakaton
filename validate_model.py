"""Capture or compare object IDs and security properties through the Renga API."""
import argparse
import json
import sys
from pathlib import Path

import pywintypes
from quest import ENC, SEC, canonical, objects, opened, properties, value


def load_baseline(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Повторяющийся ключ в эталоне: {key!r}")
            result[key] = value
        return result

    data = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("Эталон должен быть JSON-объектом с ID")
    for key, row in data.items():
        if (not key.isascii() or not key.isdecimal() or str(int(key)) != key
                or not isinstance(row, dict) or set(row) != {SEC, ENC}
                or any(val is not None and not isinstance(val, str) for val in row.values())):
            raise ValueError(f"Некорректная запись эталона: ID={key!r}")
    return data


def snapshot(model):
    with opened(model) as project:
        ids = properties(project.PropertyManager)
        return {str(obj.Id): {field: value(obj, ids, field) for field in (SEC, ENC)}
                for obj in objects(project)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["capture", "compare"])
    parser.add_argument("model", type=Path)
    parser.add_argument("baseline", type=Path)
    args = parser.parse_args()
    expected = load_baseline(args.baseline) if args.mode == "compare" else None
    current = snapshot(args.model)
    if args.mode == "capture":
        with args.baseline.open("xb") as out:
            out.write(canonical(current))
        print(f"Объектов в эталоне: {len(current)}")
        return 0
    changed = False
    for key in sorted(current.keys() | expected.keys(), key=int):
        if current.get(key) != expected.get(key):
            changed = True
            print(f"ID={key}: {expected.get(key)} → {current.get(key)}")
    if not changed:
        print(f"Совпали все {len(current)} объектов и их свойства безопасности")
    return int(changed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, RuntimeError, pywintypes.com_error) as error:
        sys.exit(str(error))
