"""Алфавиты и потоковое чтение словаря."""


def resolve_charset(value):
    lower = "abcdefghijklmnopqrstuvwxyz"
    upper = lower.upper()
    digits = "0123456789"
    return {"digits": digits, "lower": lower, "upper": upper,
            "alnum": lower + upper + digits, "lower+digits": lower + digits,
            "printable": "".join(chr(i) for i in range(32, 127)),
            "all": "".join(chr(i) for i in range(32, 127))}.get(value, value)


def read_batches(path, stop, batch_size=2048):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as stream:
        batch = []
        for line in stream:
            if stop.is_set():
                return
            candidate = line.removesuffix("\n").removesuffix("\r")
            if not candidate:
                continue
            batch.append(candidate)
            if len(batch) == batch_size:
                yield batch
                batch = []
        if batch and not stop.is_set():
            yield batch
