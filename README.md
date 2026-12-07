# plugin-aws-iam-role-policies

OPA policy bundle for [plugin-aws-iam](https://github.com/compliance-framework/plugin-aws-iam). Per-role AWS IAM checks: trust policies and unused roles. Evaluated against each `iam-role` subject.

The plugin runs this bundle against the right subjects because its name contains `iam-role-policies`.

## Policies

| Policy | Checks that | SOC 2 controls | CIS AWS v3 |
|--------|-------------|----------------|------------|
| `iam_deny_untrusted_role_trust` | IAM role trust policies must only trust known principals | ctrl-cc6-1-014, ctrl-cc6-2-011, ctrl-cc6-3-003 | - |
| `iam_deny_unused_roles` | IAM roles unused for longer than the limit must be reviewed | ctrl-cc6-2-021, ctrl-cc6-2-022, ctrl-cc6-3-012 | - |

The full mapping, with the input fields each policy reads, is in plugin-aws-iam's `docs/control-mapping.md`.

## data.json reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `trusted_account_ids` | `string[]` | `[]` | Other AWS accounts that role trust policies may name |
| `max_role_unused_days` | `number` | `90` | Roles not assumed for longer (or never assumed since creation) are flagged |
| `exclude_service_linked_roles` | `bool` | `true` | Pass AWS-managed service-linked roles in the unused-role check |

The CCF agent does not read `data.json` from OCI bundles: copy every key into the agent's `policy_data` (see plugin-aws-iam's `examples/agent-config.yaml`).

## Development

```sh
make test       # opa test policies
make validate   # opa check policies
make build      # dist/bundle.tar.gz
```

CI also runs `opa fmt`, `opa check --strict` and Regal.

## Adding a policy

1. Add `policies/iam_<check>.rego` with package `compliance_framework.iam_<check>`, a `# METADATA` block whose `custom.controls` lists at least one control ID, `title`, `description` and `risk_templates` whose `violation_ids` match the rule's `id`s.
2. Guard every rule with `input.resource_type == "iam-role"`, and write negations as `not input.x == value` so a missing field is a violation.
3. Read every threshold from `data` and add its default to `policies/data.json`.
4. Add `policies/iam_<check>_test.rego` with a passing test, a failing test and boundary tests for each threshold. Pin the clock with `with time.now_ns as ...` for date checks.
