import json, unittest
from pathlib import Path
from policy import decide

class PolicyTest(unittest.TestCase):
    def setUp(self):
        p=Path(__file__).resolve().parents[1]/"examples"
        self.policy=json.loads((p/"policy.json").read_text())
        self.request=json.loads((p/"request.json").read_text())
    def test_allow(self): self.assertTrue(decide(self.policy,self.request)["allow"])
    def test_cross_tenant(self):
        self.assertFalse(decide(self.policy,dict(self.request,resource_tenant="beta"))["allow"])
    def test_default_deny(self):
        self.assertFalse(decide(self.policy,dict(self.request,action="write"))["allow"])
    def test_explicit_deny(self):
        self.assertEqual(decide(self.policy,dict(self.request,subject="bob",action="delete"))["reason"],"explicit deny")
    def test_unknown_subject(self):
        self.assertFalse(decide(self.policy,dict(self.request,subject="nobody"))["allow"])
    def test_invalid(self):
        self.assertFalse(decide(self.policy,{})["allow"])

    def test_bad_schema_denied(self):
        for policy in (None, {"memberships":[]}, {"rules":[None]}):
            with self.subTest(policy=policy): self.assertFalse(decide(policy,self.request)["allow"])
        self.assertFalse(decide(self.policy,[])["allow"])

    def test_tenant_membership_not_inherited(self):
        policy={"memberships":{"alpha":{"alice":["reader"]}}, "rules":[{"tenant":"*","role":"reader","action":"*","resource":"*","effect":"allow"}]}
        self.assertFalse(decide(policy,{"subject":"alice","tenant":"beta","resource_tenant":"beta","action":"read","resource":"report"})["allow"])

    def test_wildcard_deny_overrides_allow(self):
        policy={"memberships":{"alpha":{"alice":["reader"]}}, "rules":[{"tenant":"*","role":"reader","action":"*","resource":"*","effect":"allow"},{"tenant":"alpha","role":"reader","action":"read","resource":"*","effect":"deny"}]}
        self.assertFalse(decide(policy,{"subject":"alice","tenant":"alpha","resource_tenant":"alpha","action":"read","resource":"report"})["allow"])
