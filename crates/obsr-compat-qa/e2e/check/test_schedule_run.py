from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


FIXTURES = Path(__file__).parent
schedule_run = runpy.run_path(str(FIXTURES / "schedule-run.py"))
Cell = schedule_run["Cell"]


class ScheduleRunTest(unittest.TestCase):
    def test_mixed_trigger_keeps_policy_write_separate_from_ordered_inputs(self):
        write_cursor = (21, 4)
        source_cursor = (22, 5)
        dependency_cursor = (23, 6)
        input_cursors = {"source": source_cursor, "dependency": dependency_cursor}
        # Store the dependency first so DB record order cannot prove input order.
        outbox = [
            dict(cursor=dependency_cursor, version=1, kind="source.changed",
                 payload=dict(project="dep", package="library", change="source")),
            dict(cursor=write_cursor, version=1, kind="project.changed",
                 payload=dict(project="target", change="meta")),
            dict(cursor=source_cursor, version=1, kind="source.changed",
                 payload=dict(project="target", package="probe", change="source")),
        ]
        lab = Mock(spec=schedule_run["Lab"])
        lab.fixtures = FIXTURES
        lab.timeout = 1
        lab.pg.return_value = dict(
            events=outbox, consumers=[dict(name="scheduler", last_tx_id="23", last_id=6)],
            jobs=[dict(id="job", attempt=1, state="scheduled", lease_id=None, worker_id=None,
                       cancel_requested_at=None, buildinfo="<buildinfo />")],
        )
        lab.request.side_effect = [
            (200, "<package />", "package-etag"),
            (200, "<project><check><disable /></check></project>", "old-etag"),
            (200, "<project><check><disable /></check></project>", "old-etag"),
            (200, "", None),
            (200, "<project><check><enable /></check></project>", "new-etag"),
        ]

        def observe(_cell_id, op, *, case, **args):
            if op == "access":
                return {"api": "http://lab.invalid"}
            if op == "arm":
                return {"gate": args["point"]}
            if op == "release":
                return {}
            if op == "mutate":
                if args["action"] == "change_input":
                    return {"cursor": input_cursors[args["role"]]}
                return {}
            point = args["point"]
            if point == "write_committed":
                return dict(tx_id=write_cursor[0], began=1, committed=2)
            if point == "event_consumed":
                return dict(observed=3, consumer="scheduler", cursor_before=(0, 0),
                            cursor_after=args["cursor"], consumed=3)
            if point == "enqueue_committed":
                self.assertEqual(args["cursors"], [source_cursor, dependency_cursor])
                return dict(job_id="job", tx_id=24, began=4, policy_read=5, committed=6)
            if point == "evaluation":
                return dict(started=4, completed=5, repository_id="repo", epoch=1,
                            branch=args["branch"], trace=(args["branch"], args["cursor"]))
            if point in ("input_installed", "paused", "published"):
                return {}
            self.fail(f"unexpected Lab call: {op} {args}")

        lab.call.side_effect = observe
        fixture = dict.fromkeys(schedule_run["PARTS"], "fixture")
        with ThreadPoolExecutor(max_workers=1) as executor:
            cell = Cell(lab, executor, fixture, "old", "new")
            cell.target = dict(project="target", package="probe", repository="repo",
                               dependency_project="dep", consumer_layer=None)
            cell.floor = 0
            with (
                patch.object(cell, "snapshot", return_value={}),
                patch.object(cell, "inputs", return_value={}),
                patch.object(cell, "sample", return_value={}),
            ):
                evidence = cell.trigger("project", True, "mixed")

        write = evidence["write"]
        self.assertEqual(write["write_tx_id"], write_cursor[0])
        self.assertEqual(write["event"]["cursor"], write_cursor)
        self.assertEqual(write["event"]["kind"], "project.changed")
        self.assertEqual(write["quick"]["trace"], ("quick", write_cursor))
        self.assertEqual(write["full"]["trace"], ("full", write_cursor))
        self.assertEqual([(event["cursor"], event["payload"]["project"])
                          for event in evidence["events"]],
                         [(source_cursor, "target"), (dependency_cursor, "dep")])


if __name__ == "__main__":
    unittest.main()
