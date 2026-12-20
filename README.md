# Tenant-aware IAM policy lab
A small, deterministic Python authorization simulator for studying role-based access control, tenant isolation, explicit denies and least privilege. **Independent portfolio demonstration; not a production authorization engine or identity provider.**

## Architecture
```mermaid
flowchart LR
 R[Request JSON] --> V[Validate request]
 V --> T{Same tenant?}
 T -- No --> D[Deny]
 T -- Yes --> M[Resolve tenant membership]
 M --> P[Match role and permission rules]
 P --> E{Explicit deny?}
 E -- Yes --> D
 E -- No --> A{Allow rule?}
 A -- Yes --> Y[Allow]
 A -- No --> D
```
## Run
Requires Python 3.10+; no third-party dependencies.
```bash
python policy.py examples/policy.json examples/request.json
python -m unittest discover -s tests -v
```
Expected response: `{"allow": true, "reason": "matching role permission"}`. Denied decisions exit with code 3. Invalid input exits with code 2.
## Demonstrated concepts
Tenant-scoped roles, default deny, deny precedence, action/resource matching, deterministic tests.
## Limitations
Input is trusted synthetic JSON. No cryptographic authentication, persistence, audit integrity or enforcement at an API boundary. Do not use for real access control. Extend with schema validation and verified identity only in a separately reviewed implementation.

See [authorization design notes](docs/design-notes.md) for trust boundaries and a tenant isolation exercise.
