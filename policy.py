"""Educational authorization simulator; NOT an authentication or production IAM service."""
import argparse, json
from pathlib import Path

def decide(policy, request):
    if not isinstance(policy,dict) or not isinstance(request,dict):
        return {"allow":False,"reason":"invalid input"}
    fields=("subject","tenant","resource_tenant","action","resource")
    if not all(isinstance(request.get(k),str) and request[k] for k in fields):
        return {"allow":False,"reason":"invalid request"}
    if request["tenant"] != request["resource_tenant"]:
        return {"allow":False,"reason":"cross-tenant access denied"}
    memberships=policy.get("memberships",{})
    rules=policy.get("rules",[])
    if not isinstance(memberships,dict) or not isinstance(rules,list):
        return {"allow":False,"reason":"invalid policy"}
    tenant_members=memberships.get(request["tenant"],{})
    if not isinstance(tenant_members,dict) or any(not isinstance(rule,dict) for rule in rules):
        return {"allow":False,"reason":"invalid policy"}
    roles=tenant_members.get(request["subject"], [])
    if not isinstance(roles,list):
        return {"allow":False,"reason":"invalid membership"}
    matches=[]
    for rule in rules:
        if rule.get("tenant") not in (request["tenant"],"*"):
            continue
        if rule.get("role") not in roles:
            continue
        if rule.get("action") not in (request["action"],"*"):
            continue
        if rule.get("resource") not in (request["resource"],"*"):
            continue
        matches.append(rule.get("effect"))
    if "deny" in matches:
        return {"allow":False,"reason":"explicit deny"}
    if "allow" in matches:
        return {"allow":True,"reason":"matching role permission"}
    return {"allow":False,"reason":"default deny"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy",type=Path)
    parser.add_argument("request",type=Path)
    args=parser.parse_args()
    try:
        result=decide(json.loads(args.policy.read_text()),json.loads(args.request.read_text()))
    except (OSError,ValueError,TypeError,AttributeError) as exc:
        parser.error(f"invalid input: {exc}")
    print(json.dumps(result,indent=2))
    return 0 if result["allow"] else 3

if __name__=="__main__":
    raise SystemExit(main())
