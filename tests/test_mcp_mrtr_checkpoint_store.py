"""Unit tests for mcp-mrtr-checkpoint-store."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_mrtr_checkpoint_store import (
    MrtrCheckpointError,
    MrtrCheckpointPolicy,
    MrtrCheckpointStore,
)
from mcp_mrtr_checkpoint_store.cli import main as cli_main


class _FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class TestMcpMrtrCheckpointStore(unittest.TestCase):
    def test_issue_verify_and_resume_roundtrip(self) -> None:
        clock = _FakeClock(1000.0)
        policy = MrtrCheckpointPolicy(
            default_ttl_seconds=300,
            allowed_transitions={"step_a": ("step_b",), "step_b": ("done",)},
        )
        store = MrtrCheckpointStore("strong-secret-key", policy=policy, clock=clock)
        cursor = store.issue_checkpoint("wf-1", "step_a", {"count": 1})
        decoded = store.verify_cursor(cursor)
        self.assertEqual(decoded.workflow_id, "wf-1")
        self.assertEqual(decoded.sequence, 1)

        resumed = store.resume_checkpoint(cursor, "step_b", patch_data={"count": 2}, idempotency_key="k1")
        self.assertTrue(resumed.accepted)
        self.assertEqual(resumed.next_step, "step_b")
        self.assertEqual(resumed.state_data["count"], 2)
        self.assertIsNotNone(resumed.cursor_token)

    def test_rejects_tampered_cursor(self) -> None:
        store = MrtrCheckpointStore("strong-secret-key")
        cursor = store.issue_checkpoint("wf-2", "init", {"ok": True})
        tampered = cursor[:-4] + ("AAAA" if cursor[-4:] != "AAAA" else "BBBB")
        with self.assertRaises(MrtrCheckpointError):
            store.verify_cursor(tampered)

    def test_rejects_expired_cursor(self) -> None:
        clock = _FakeClock(500.0)
        store = MrtrCheckpointStore("strong-secret-key", clock=clock)
        cursor = store.issue_checkpoint("wf-3", "init", ttl_seconds=60)
        clock.now = 561.0
        with self.assertRaises(MrtrCheckpointError):
            store.verify_cursor(cursor)

    def test_idempotency_replay_vs_double_spend(self) -> None:
        store = MrtrCheckpointStore("strong-secret-key")
        cursor = store.issue_checkpoint("wf-4", "auth", {})
        first = store.resume_checkpoint(cursor, "confirm", idempotency_key="idem-42")
        self.assertFalse(first.replayed)

        replay = store.resume_checkpoint(cursor, "confirm", idempotency_key="idem-42")
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.cursor_token, first.cursor_token)

        with self.assertRaises(MrtrCheckpointError):
            store.resume_checkpoint(cursor, "confirm", idempotency_key="different-key")

    def test_illegal_transition_and_max_steps(self) -> None:
        policy = MrtrCheckpointPolicy(max_steps=2, allowed_transitions={"start": ("middle",)})
        store = MrtrCheckpointStore("strong-secret-key", policy=policy)
        c1 = store.issue_checkpoint("wf-5", "start", {})
        with self.assertRaises(MrtrCheckpointError):
            store.resume_checkpoint(c1, "skip_to_end")

        c2 = store.resume_checkpoint(c1, "middle").cursor_token or ""
        with self.assertRaises(MrtrCheckpointError):
            store.resume_checkpoint(c2, "third")

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["idempotent_replay"]["replayed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mrtr.json"
            p.write_text(
                json.dumps({"workflow_id": "wf-cli", "step": "s1", "next_step": "s2", "state_data": {"x": 9}}),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            rep = json.loads(buf2.getvalue())
            self.assertEqual(rep["next_step"], "s2")


if __name__ == "__main__":
    unittest.main()
