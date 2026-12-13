"""Exercise ticket routing without contacting real trackers."""
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
loader = SourceFileLoader("ase_ticket_sync", str(Path(__file__).resolve().parents[2] / "bin/ase-sync-tickets"))
tickets = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(tickets)


class FakeTracker:
    def __init__(self):
        self.history = []
        self.lose_create_response = False

    def create(self, title, body, marker, priority):
        self.history.append(("create", marker))
        if self.lose_create_response:
            raise tickets.TicketError("simulated lost response")
        return "7"

    def get(self, issue, marker):
        self.history.append(("read", issue, marker))
        if issue != "7":
            raise tickets.TicketError("unbound issue")
        return "open"

    def transition(self, issue, marker, closed):
        self.history.append(("transition", issue, closed))


class Reconciliation(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE tickets(binding TEXT PRIMARY KEY, remote_id TEXT, applied_episode INTEGER, applied_status TEXT)")
        self.provider = FakeTracker()
        self.row = {"id": 42, "advisory_id": "CVE-2024-99999", "purl": "pkg:npm/example@1",
                    "last_match_evaluation_id": 12, "state": "observed"}

    def run_case(self, **overrides):
        return tickets.reconcile(self.db, self.provider, "binding", self.row | overrides, "P0")

    def test_exact_lifecycle_and_no_duplicate_creation(self):
        self.assertEqual(self.run_case(active_exception_id=3), "ineligible")
        self.assertEqual(self.run_case(state="not_observed"), "ineligible")
        self.assertEqual(self.run_case(), "created")
        self.assertEqual(self.run_case(), "unchanged")
        self.assertEqual(self.run_case(state="not_observed"), "unchanged")
        self.assertEqual(self.run_case(remediation_status="resolved"), "unchanged")
        self.assertEqual(self.run_case(remediation_status="resolved", latest_remediation_id=4), "resolved")
        self.assertEqual(self.run_case(remediation_status="resolved", latest_remediation_id=4), "unchanged")
        self.assertEqual(self.run_case(remediation_status="reopened", latest_remediation_id=4), "reopened")
        self.assertEqual(self.run_case(remediation_status="reopened", latest_remediation_id=4), "unchanged")
        self.assertEqual(self.provider.history, [
            ("create", "binding"), ("read", "7", "binding"),
            ("transition", "7", True), ("transition", "7", False),
        ])

    def test_uncertain_creation_requires_verified_adoption(self):
        self.provider.lose_create_response = True
        with self.assertRaises(tickets.TicketError):
            self.run_case()
        self.assertEqual(self.run_case(), "creation_uncertain")
        with self.assertRaises(tickets.TicketError):
            tickets.reconcile(self.db, self.provider, "binding", self.row, "P0", "8")
        self.assertEqual(tickets.reconcile(self.db, self.provider, "binding", self.row, "P0", "7"), "adopted")
        self.assertEqual(self.run_case(), "unchanged")
        self.assertEqual(self.provider.history.count(("create", "binding")), 1)

    def test_binding_survives_credential_and_workflow_changes(self):
        row = self.row | {"provider": "OSV"}
        route = {"provider": "jira", "host": "example.atlassian.net", "project": "SEC",
                 "target": 12, "destination": "ticketing"}
        key = tickets.binding("installation", route, "source", row)
        self.assertEqual(key, tickets.binding("installation", route | {"closed_state": "8"}, "source", row))
        self.assertNotEqual(key, tickets.binding("installation", route | {"project": "OPS"}, "source", row))


class RemoteContracts(unittest.TestCase):
    def test_github_updates_only_bound_issues(self):
        with patch.object(tickets, "Http") as http:
            tracker = tickets.GitHub({"repository": "example/project", "p0_label": "priority: high"}, "token")
            entry = {"number": 7, "repository_url": tracker.repo_url, "state": "open",
                     "body": tickets.marker_line("binding")}
            http.return_value.request.side_effect = [{"number": 7}, entry, {}, entry | {"state": "closed"}]
            self.assertEqual(tracker.create("title", "body", "binding", "P0"), "7")
            self.assertEqual(http.return_value.request.call_args.args[2]["labels"], ["priority: high"])
            tracker.transition("7", "binding", True)
            self.assertEqual(http.return_value.request.call_args_list[2].args[2],
                             {"state": "closed", "state_reason": "completed"})
            http.return_value.request.side_effect = [entry | {"pull_request": {}}]
            with self.assertRaises(tickets.TicketError):
                tracker.transition("7", "binding", False)

    def test_jira_checks_available_transition_and_project(self):
        route = {"host": "example.atlassian.net", "project": "SEC", "issue_type": "1",
                 "closed_transition": "7", "closed_state": "4", "reopened_transition": "8",
                 "reopened_state": "2", "p0_priority": "1", "user_env": "ASE_TEST_JIRA_USER"}
        with patch.object(tickets, "Http") as http, patch.dict("os.environ", {"ASE_TEST_JIRA_USER": "a@example.com"}):
            tracker = tickets.Jira(route, "token")
            def entry(status):
                return {"key": "SEC-1", "fields": {"project": {"key": "SEC"}, "labels": ["binding"], "status": {"id": status}}}
            http.return_value.request.side_effect = [
                {"key": "SEC-1"}, entry("2"), {"transitions": [{"id": "7", "to": {"id": "4"}}]}, {}, entry("4"),
            ]
            self.assertEqual(tracker.create("title", "body", "binding", "P0"), "SEC-1")
            self.assertEqual(http.return_value.request.call_args.args[2]["fields"]["priority"], {"id":"1"})
            tracker.transition("SEC-1", "binding", True)
            http.return_value.request.side_effect = [entry("4"), {"transitions": [{"id": "8", "to": {"id": "9"}}]}]
            with self.assertRaises(tickets.TicketError):
                tracker.transition("SEC-1", "binding", False)

    def test_linear_rejects_graphql_errors_and_verifies_team(self):
        team, closed, opened, issue = [f"00000000-0000-4000-8000-00000000000{i}" for i in range(4)]
        with patch.object(tickets, "Http") as http:
            tracker = tickets.Linear({"team": team, "closed_state": closed, "reopened_state": opened}, "token")
            def entry(state):
                return {"data": {"issue": {"id": issue, "team": {"id": team}, "state": {"id": state},
                                           "description": tickets.marker_line("binding")}}}
            http.return_value.request.side_effect = [
                {"data": {"issueCreate": {"success": True, "issue": {"id": issue}}}},
                entry(opened), {"data": {"issueUpdate": {"success": True}}}, entry(closed),
                {"errors": [{"message": "unauthorized"}]},
            ]
            self.assertEqual(tracker.create("title", "body", "binding", "P0"), issue)
            self.assertEqual(http.return_value.request.call_args.args[2]["variables"]["input"]["priority"], 1)
            tracker.transition(issue, "binding", True)
            with self.assertRaises(tickets.TicketError):
                tracker.transition(issue, "binding", False)


if __name__ == "__main__":
    unittest.main()
