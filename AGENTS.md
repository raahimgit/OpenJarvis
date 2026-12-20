# OpenJarvis engineering instructions

Before any implementation, bug fix, refactor, feature, or integration work, read [Reliability-First Engineering](.agents/skills/openjarvis-reliability-engineering/SKILL.md).

- Read the repository-root `roadmap.md` for the current execution state and next milestone. Treat archived snapshots as historical, not current.
- Inspect the relevant source, contracts, established abstractions, lifecycle, persistence, and tests before proposing or changing behavior.
- Trace the affected user flow across UI, IPC, API, backend, storage, worker, and native execution boundaries as applicable.
- Establish the expected behavior and root cause from evidence before editing. Revise the diagnosis when evidence contradicts it.
- Prefer existing tested abstractions and established platform libraries. Avoid parallel implementations, speculative fixes, broad rewrites, unrelated cleanup, and unnecessary infrastructure.
- Treat integration behavior and actual user-visible results as acceptance criteria. Add focused regression coverage for the root cause.
- Preserve approval, authentication, identity, digest, isolation, and fail-closed guarantees.
- Run focused tests first, then relevant integration and native tests. Report only tests, builds, or interactions that actually ran and whose results were observed.
- If an environment blocks a required check, name the precise limitation, run other valid checks, and leave the blocked acceptance gate open.
- Keep work moving toward the next concrete product milestone. Update the authoritative roadmap with meaningful demonstrated outcomes and remaining blockers; do not expand it with aspirational claims.
