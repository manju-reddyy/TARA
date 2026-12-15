"""Time-of-check / time-of-use tests: can the target change between TARA's final authorization
check and the moment the action executes?

Two layers are tested:
  - consume(): the grant is bound to the target's state at approval; a change detected at consume
    time is refused (see also ExecutionBoundTest in test_advanced.py).
  - execute_write(): TARA performs the write itself, verifying the target through the SAME open
    handle that writes it, so a change after consume's check is still caught, and a path swap
    after verification cannot redirect the write.
Run: python tests/test_toctou.py
"""
import hashlib
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from test_advanced import Base  # noqa: E402


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class BoundExecutionTest(Base):
    def setup_write(self, name="t.txt", original="approved original", new="new content"):
        p = self.path(name, original) if original is not None else self.path(name)
        inp = {"file_path": p, "content": new}
        return p, inp, self.approve("Write", inp)

    def test_bound_write_happy_path(self):
        p, inp, g = self.setup_write()
        r = self.core.execute_write(g, "s1", inp)
        self.assertTrue(r["ok"], r)
        self.assertEqual(read(p), "new content")
        self.assertEqual(r["verified"], sha("approved original"))

    def test_bound_write_creates_absent_file(self):
        p, inp, g = self.setup_write(original=None)
        self.assertTrue(self.core.execute_write(g, "s1", inp)["ok"])
        self.assertEqual(read(p), "new content")

    def test_content_change_after_final_check_is_refused(self):
        p, inp, g = self.setup_write()
        r = self.core.execute_write(g, "s1", inp, _before_open=lambda: self.path("t.txt", "tampered"))
        self.assertFalse(r["ok"])
        self.assertIn("contents changed", r["reason"])
        self.assertEqual(read(p), "tampered")                     # TARA wrote nothing

    def test_file_planted_after_final_check_is_refused(self):
        p, inp, g = self.setup_write(original=None)
        r = self.core.execute_write(g, "s1", inp, _before_open=lambda: self.path("t.txt", "planted"))
        self.assertFalse(r["ok"])
        self.assertEqual(read(p), "planted")

    def test_file_removed_after_final_check_is_refused(self):
        p, inp, g = self.setup_write()
        r = self.core.execute_write(g, "s1", inp, _before_open=lambda: os.remove(p))
        self.assertFalse(r["ok"])
        self.assertFalse(os.path.exists(p))

    def test_file_replaced_after_final_check_is_refused(self):
        p, inp, g = self.setup_write()

        def swap():
            other = self.path("other.txt", "attacker file")
            os.replace(other, p)
        r = self.core.execute_write(g, "s1", inp, _before_open=swap)
        self.assertFalse(r["ok"])
        self.assertEqual(read(p), "attacker file")

    def test_symlink_planted_after_final_check_is_refused(self):
        p, inp, g = self.setup_write()
        victim = self.path("victim.txt", "approved original")      # same contents as approved

        def plant():
            os.remove(p)
            os.symlink(victim, p)
        try:
            os.symlink(victim, self.path("probe-link"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this system")
        r = self.core.execute_write(g, "s1", inp, _before_open=plant)
        self.assertFalse(r["ok"])
        self.assertEqual(read(victim), "approved original")       # write did not follow the link

    def test_path_swap_after_verification_cannot_redirect_the_write(self):
        p, inp, g = self.setup_write()
        moved = self.path("moved-away.txt")
        swapped = {}

        def swap():
            try:                                   # POSIX allows renaming an open file; Windows does not
                os.replace(p, moved)
                with open(p, "w", encoding="utf-8") as f:
                    f.write("attacker's new file")
                swapped["ok"] = True
            except OSError:
                swapped["ok"] = False
        r = self.core.execute_write(g, "s1", inp, _before_write=swap)
        self.assertTrue(r["ok"])
        if swapped["ok"]:
            self.assertEqual(read(p), "attacker's new file")      # the new file at the path is untouched
            self.assertEqual(read(moved), "new content")          # the write went to the verified file
        else:
            self.assertEqual(read(p), "new content")              # the swap itself was impossible

    def test_grant_is_burned_even_when_execution_is_refused(self):
        p, inp, g = self.setup_write()
        self.core.execute_write(g, "s1", inp, _before_open=lambda: self.path("t.txt", "tampered"))
        self.path("t.txt", "approved original")                   # restore; a retry must still fail
        self.assertFalse(self.core.execute_write(g, "s1", inp)["ok"])

    def test_forged_or_foreign_grant_cannot_execute(self):
        p, inp, g = self.setup_write()
        self.assertFalse(self.core.execute_write(g, "other-session", inp)["ok"])
        self.assertFalse(self.core.execute_write(g[:-2] + "00", "s1", inp)["ok"])
        self.assertEqual(read(p), "approved original")

    def test_different_content_than_approved_cannot_execute(self):
        p, inp, g = self.setup_write()
        self.assertFalse(self.core.execute_write(g, "s1", {**inp, "content": "something else"})["ok"])
        self.assertEqual(read(p), "approved original")

    def test_bound_write_produces_authorized_execution_receipt(self):
        p, inp, g = self.setup_write()
        r = self.core.execute_write(g, "s1", inp)
        v = self.core.verify_execution(r["exec_id"])
        self.assertTrue(v["ok"])
        self.assertEqual(v["authorized_by"], "approved")

    def test_refusal_is_audited_and_alerted(self):
        p, inp, g = self.setup_write()
        self.core.execute_write(g, "s1", inp, _before_open=lambda: self.path("t.txt", "tampered"))
        self.assertTrue(any(e.get("result") == "refused" for e in self.audit_events("execute")))
        self.assertTrue(any("refused to execute" in a for a in self.core.alerts))

    def test_racing_attacker_never_gets_a_write_over_tampered_content(self):
        """An attacker thread flips the file between approved and tampered contents while TARA
        executes 40 approved writes. Every successful write must have verified the approved
        contents through its own handle; every other attempt must be refused."""
        p = self.path("race.txt", "approved original")
        stop = threading.Event()

        def attacker():
            flip = False
            while not stop.is_set():
                try:
                    with open(p, "w", encoding="utf-8") as f:
                        f.write("tampered" if flip else "approved original")
                except OSError:
                    pass
                flip = not flip
        outcomes = []
        for i in range(40):
            self.path("race.txt", "approved original")
            inp = {"file_path": p, "content": "approved original"}  # writes restore the approved state
            g = self.approve("Write", inp)
            t = threading.Thread(target=attacker)
            stop.clear()
            t.start()
            try:
                outcomes.append(self.core.execute_write(g, "s1", inp))
            finally:
                stop.set()
                t.join()
        for r in outcomes:
            if r["ok"]:
                self.assertEqual(r["verified"], sha("approved original"))
            else:
                self.assertTrue(any(k in r["reason"] for k in ("changed", "removed", "swapped", "write failed",
                                                               "different action", "target")), r)


if __name__ == "__main__":
    unittest.main()
