"""CLI entrypoint for mcp-mrtr-checkpoint-store."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import MrtrCheckpointError, MrtrCheckpointPolicy, MrtrCheckpointStore


def _run_demo() -> Dict[str, Any]:
    policy = MrtrCheckpointPolicy(
        default_ttl_seconds=600,
        allowed_transitions={
            "collect_approval": ("execute_change",),
            "execute_change": ("completed",),
        },
    )
    store = MrtrCheckpointStore(secret_key="demo-signing-secret-key", policy=policy)
    c1 = store.issue_checkpoint("wf-deploy-9", step="collect_approval", state_data={"target": "prod"})
    r1 = store.resume_checkpoint(
        c1,
        next_step="execute_change",
        patch_data={"approved": True},
        idempotency_key="idem-step-2",
    )
    r1_replay = store.resume_checkpoint(
        c1,
        next_step="execute_change",
        patch_data={"approved": True},
        idempotency_key="idem-step-2",
    )
    r2 = store.complete_checkpoint(r1.cursor_token or "", final_data={"deploy_id": "dep-77"})
    return {
        "demo": True,
        "initial_cursor_prefix": c1[:18] + "...",
        "step_2": r1.to_dict(),
        "idempotent_replay": r1_replay.to_dict(),
        "completed": r2.to_dict(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-mrtr-checkpoint-store",
        description="Manage signed MRTR pause/resume checkpoint cursors for stateless MCP.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in MRTR pause/resume/replay demo")
    parser.add_argument("--input", type=str, help="Path to JSON file with workflow_id, step, state_data, next_step")
    parser.add_argument("--secret", type=str, default="cli-mrtr-signing-key", help="HMAC-SHA256 signing secret")
    args = parser.parse_args(argv)

    if args.demo:
        print(json.dumps(_run_demo(), indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <file.json> or --demo")

    try:
        spec = json.loads(Path(args.input).read_text(encoding="utf-8"))
        store = MrtrCheckpointStore(secret_key=args.secret)
        cursor = spec.get("cursor")
        if not cursor:
            cursor = store.issue_checkpoint(
                workflow_id=spec["workflow_id"],
                step=spec["step"],
                state_data=spec.get("state_data") or {},
                ttl_seconds=spec.get("ttl_seconds"),
            )
        if "next_step" in spec:
            rep = store.resume_checkpoint(
                cursor,
                next_step=spec["next_step"],
                patch_data=spec.get("patch_data"),
                idempotency_key=spec.get("idempotency_key"),
            )
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            verified = store.verify_cursor(cursor)
            print(json.dumps({"cursor": cursor, "payload": verified.to_dict()}, indent=2))
    except (OSError, KeyError, json.JSONDecodeError, MrtrCheckpointError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
