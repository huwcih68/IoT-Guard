"""Preview the schemas of the first complete members with bounded reads."""

import argparse

from readers import iot_logs, nbaiot_logs, unsw_logs

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["sample", "full"], default="sample")
    args = parser.parse_args()
    failures = []
    for source in [iot_logs, unsw_logs, nbaiot_logs]:
        try:
            for *key, f in source(args.mode == "full"):
                print(*key, flush=True)
                for _ in range(10):
                    row = f.readline(4096)
                    if not row.startswith(b"#") or row.startswith(b"#fields"):
                        print(row[:185].decode("ascii", errors="replace").strip(), flush=True)
                        break
        except Exception as exc:  # noqa: BLE001 - collect per-source failures and return nonzero
            failures.append(f"{source.__name__}: {exc}")
    if failures:
        raise SystemExit(str(failures))
