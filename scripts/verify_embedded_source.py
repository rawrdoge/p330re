#!/usr/bin/env python3
"""Audit the embedded Round-6 source of one bootstrap_spine.py against another (e.g. your ORIGINAL vs this revision).

Usage: python3 verify_embedded_source.py ORIGINAL_bootstrap_spine.py bootstrap_spine.py [--diff] [--strict]

Both files are imported (they run nothing on import) and every embedded text is compared:
  data files (ledger, schema, negative-results register, restored evidence)  must match exactly -- JSON may differ in
      whitespace only; anything else is a MISMATCH and the exit status is 1.
  scripts (addr_map, regression_suite, ledger_ci)  are reported as identical or CHANGED with +added/-removed line
      counts. --diff prints the full unified diff so every change can be reviewed.
  --strict  treat CHANGED scripts as failures too (use it to prove two files embed the same source).
Exit 0 iff no data mismatch (and, with --strict, no changed script).
"""
import difflib, importlib.util as u, json, sys


def load(path, name):
    s = u.spec_from_file_location(name, path)
    m = u.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def main(argv):
    flags = {a for a in argv if a.startswith("--")}
    paths = [a for a in argv if not a.startswith("--")]
    if len(paths) != 2 or flags - {"--diff", "--strict"}:
        sys.exit(__doc__)
    old, new = load(paths[0], "old"), load(paths[1], "new")
    olds, news = dict(old.FIXED), dict(new.FIXED)
    olds["R6_RESTORED"], news["R6_RESTORED"] = old.R6_RESTORED, new.R6_RESTORED
    bad = changed = 0
    diffs = []
    for k in list(olds) + [k for k in news if k not in olds]:
        if k not in news:
            print("%-34s MISSING in second file" % k); bad += 1; continue
        if k not in olds:
            print("%-34s EXTRA in second file" % k); bad += 1; continue
        a, b = olds[k], news[k]
        if a == b:
            print("%-34s identical" % k); continue
        if not k.endswith(".py"):
            if json.loads(a) == json.loads(b):
                print("%-34s same JSON content" % k)
            else:
                print("%-34s MISMATCH (data differs)" % k); bad += 1
            continue
        d = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "ORIGINAL/" + k, "NEW/" + k, lineterm="", n=2))
        add = sum(1 for x in d if x.startswith("+") and not x.startswith("+++"))
        rem = sum(1 for x in d if x.startswith("-") and not x.startswith("---"))
        print("%-34s CHANGED  +%d / -%d lines" % (k, add, rem)); changed += 1; diffs.extend(d)
    if "--diff" in flags and diffs:
        print("\n" + "\n".join(diffs))
    fail = bad or (changed and "--strict" in flags)
    print("\nRESULT: %s" % ("FAIL: %d data mismatch(es), %d changed script(s)" % (bad, changed) if fail else
                            "data matches; %d script(s) changed%s" % (changed, "" if changed else " (none)")))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
