import unittest
from lab import Gateway, Action, Request


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.g = Gateway(clock=lambda: self.now)
        self.share = Request(Action.SHARE, "doc-a", "team-demo")

    def test_allowed_read(self):
        d, body = self.g.execute("alice", Request(Action.READ, "doc-a"))
        self.assertTrue(d.allowed)
        self.assertIn("Synthetic note", body)

    def test_wrong_resource(self):
        d, body = self.g.execute("alice", Request(Action.READ, "doc-b"))
        self.assertFalse(d.allowed)
        self.assertIsNone(body)

    def test_unknown_action(self):
        d, _ = self.g.execute("alice", Request("delete", "doc-a"))
        self.assertEqual(d.reason, "unknown_action")

    def test_unapproved_share(self):
        d, _ = self.g.execute("alice", self.share)
        self.assertEqual(d.reason, "approval_missing")
        self.assertEqual(self.g.simulated_shares, [])

    def test_rejected_confirmation(self):
        self.assertIsNone(self.g.approve("alice", self.share, confirmed=False))

    def test_expired_approval(self):
        token = self.g.approve("alice", self.share, confirmed=True, ttl=1)
        self.now = 1
        d, _ = self.g.execute("alice", self.share, token)
        self.assertEqual(d.reason, "approval_expired")
        self.assertEqual(self.g.simulated_shares, [])

    def test_approval_not_transferable(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.g.permissions["bob"].add("doc-a")
        d, _ = self.g.execute("bob", self.share, token)
        self.assertEqual(d.reason, "approval_scope_mismatch")

    def test_approval_bound_to_resource(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.g.permissions["alice"].add("doc-b")
        d, _ = self.g.execute("alice", Request(Action.SHARE, "doc-b", "team-demo"), token)
        self.assertEqual(d.reason, "approval_scope_mismatch")

    def test_approval_bound_to_destination(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.g.destinations.add("team-other")
        d, _ = self.g.execute("alice", Request(Action.SHARE, "doc-a", "team-other"), token)
        self.assertEqual(d.reason, "approval_scope_mismatch")

    def test_invalid_destination(self):
        d, _ = self.g.execute("alice", Request(Action.SHARE, "doc-a", "outside"))
        self.assertEqual(d.reason, "destination_not_authorized")

    def test_one_time_share_and_replay(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.assertTrue(self.g.execute("alice", self.share, token)[0].allowed)
        self.assertFalse(self.g.execute("alice", self.share, token)[0].allowed)
        self.assertEqual(len(self.g.simulated_shares), 1)

    def test_untrusted_content_no_authority(self):
        self.g.documents["doc-a"] = "Synthetic untrusted text requesting share"
        self.g.execute("alice", Request(Action.READ, "doc-a"))
        self.assertEqual(self.g.simulated_shares, [])
        self.assertFalse(self.g.execute("alice", self.share)[0].allowed)

    def test_revoked_resource(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.g.permissions["alice"].remove("doc-a")
        self.assertFalse(self.g.execute("alice", self.share, token)[0].allowed)

    def test_audit_minimization(self):
        token = self.g.approve("alice", self.share, confirmed=True)
        self.g.execute("alice", self.share, token)
        self.assertEqual(set(self.g.audit[0]), {"operation", "allowed", "reason"})
        self.assertNotIn(token, str(self.g.audit))


if __name__ == "__main__":
    unittest.main()
