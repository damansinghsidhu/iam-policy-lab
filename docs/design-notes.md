# Authorization design notes
The simulator assumes that subject and tenant are already established by a trusted caller. It does not authenticate users or validate tokens. A real service must derive these values from verified identity and trusted resource ownership.
## Evaluation
1. Reject malformed requests and cross-tenant access.
2. Resolve memberships only in the requested tenant.
3. Match role, action and resource; explicit deny takes precedence.
4. Deny when no matching allow exists.
## Lab exercise
Create users in two synthetic tenants. Give one tenant a wildcard rule, then demonstrate that the other tenant cannot inherit that membership. Add an explicit deny and rerun the unit tests. Do not use customer identities or policies.
