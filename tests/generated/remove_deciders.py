"""Does the attack of one_decider.py notice when a safeguard is gone? One at a time is taken out
of a copy of the source. An untouched copy must pass first.

Run: python3 tests/generated/remove_deciders.py [--only TEXT]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = "tests/test_one_decider.py"
# name, file, what is there, what replaces it, and for those a failure at random seldom shows, the test that must fail
SAFEGUARDS = [
    ("nothing removed", "quorum_rules.py", "", "", ""),
    ("a keeper refuses a decider that was replaced", "quorum_rules.py", "if term < promised:", "if False:", "keeps_its_word"),
    ("a keeper gives a term away once", "quorum_rules.py", "return term > promised", "return True", "keeps_its_word"),
    ("a majority, not one", "quorum_rules.py", "return keepers // 2 + 1", "return 1", "network_splits"),
    ("an answer waits until it is secured", "decisionlog.py", "                self.quorum.wait()", "                pass", "network_splits"),
    ("the fullest log is continued", "quorum_rules.py", "return max(range(len(logs))", "return min(range(len(logs))", "missed_the_last"),
    ("this machine's file is made the region's log", "decisionlog.py", "if self.mine and self.mine[-1] == text:", "if self.mine:", "another_copy"),
    ("the one standing by reads along", "decider.py", "                        quorum.keep_up(states)", "                        break", "standing_by_already"),
    ("and hears what was withdrawn", "decider.py", "        follow(target=decider.follow).start()  # also", "        pass  # also", "standing_by_already"),
    ("what it read is still the region's log", "keeper.py", "if before is not None and not follows(self.tips, after, before):", "if False:", "lost_its_place"),
    ("if not, its state is built anew", "decisionlog.py", "        if self.anew != self.quorum.anew:\n            self._again()", "        pass", "lost_its_place"),
    ("only what a majority holds is read along", "quorum_rules.py", "sorted(lengths, reverse=True)[majority(keepers) - 1]", "max(lengths)", "majority_holds"),
    ("a promise is on disk", "keeper.py", "        os.replace(new, self.promise_path)", "        pass", "keeps_its_word"),
    ("what the gateway has seen", "decider.py", "if not knows(self.log.marks, w.seen):", "if False:", "single_machine or put_back"),
    ("an old copy stays refused", "decider.py", "if self.behind.exists():", "if False:", "single_machine"),
    ("a damaged length is not a cut-off write", "decisionlog.py", "            return True\n    return False", "            return False\n    return False", "damaged"),
    ("records put aside are kept", "keeper.py", "            f.write(os.pread(self.fd, size - start, start))", "            pass", "keeps_its_word"),
]


def one(entry: tuple[str, str, str, str, str], tests: str = TESTS) -> tuple[bool, str]:
    name, file, old, new, test = entry
    with tempfile.TemporaryDirectory(prefix="without-") as d:
        copy = Path(d) / "copy"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "build", "__pycache__", "results", "recordings", ".venv", ".*_cache"))
        path = copy / "src" / "anumati" / file
        text = path.read_text()
        if old and text.count(old) != 1:
            return False, f"{name}: the text to remove is there {text.count(old)} times"
        path.write_text(text.replace(old, new) if old else text)
        env = {**os.environ, "PYTHONPATH": f"{copy / 'src'}:{copy / 'tests'}"}
        if test:
            done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", tests, "-k", test], cwd=copy, env=env, capture_output=True, text=True)
            return done.returncode == bool(old), f"{name}: {done.stdout.strip().splitlines()[-1]}"
        for seed in (1, 2, 3, 4):
            done = subprocess.run([sys.executable, "tests/generated/one_decider.py", "--seed", str(seed), "--seconds", "20"],
                                  cwd=copy, env=env, capture_output=True, text=True)
            try:
                broken = json.loads(done.stdout)["broken"]
            except ValueError:
                return False, f"{name}: {done.stderr[-300:]}"
            if broken or not old and seed == 2:
                return bool(broken) == bool(old), f"{name}: seed {seed}: {', '.join(broken) or 'breaks nothing'}"
        return False, f"{name}: NOT NOTICED"


def main(safeguards: list[tuple[str, str, str, str, str]], tests: str) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    ok = True
    with ThreadPoolExecutor(3) as pool:  # each runs six servers
        for good, said in pool.map(partial(one, tests=tests), [s for s in safeguards if a.only in s[0]]):
            ok &= good
            print("ok  " if good else "FAIL", said, flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(SAFEGUARDS, TESTS))
