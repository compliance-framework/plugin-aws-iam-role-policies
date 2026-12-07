# METADATA
# title: IAM roles unused for longer than the limit must be reviewed
# description: A role that has not been assumed for more than max_role_unused_days, or never assumed since it was created that long ago, is flagged for removal. Service-linked roles are passed when exclude_service_linked_roles is true, because AWS manages them.
# custom:
#   controls:
#     - ctrl-cc6-2-021
#     - ctrl-cc6-2-022
#     - ctrl-cc6-3-012
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_unused_roles

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

ns_per_day := ((24 * 60) * 60) * 1000000000

excluded if {
	input.is_service_linked == true
	data.exclude_service_linked_roles == true # regal ignore:unresolved-reference
}

older_than_limit(ts) if {
	limit_ns := data.max_role_unused_days * ns_per_day # regal ignore:unresolved-reference
	time.now_ns() - time.parse_rfc3339_ns(ts) > limit_ns
}

violation[{"id": "role_unused", "remarks": sprintf("role last used %s", [input.last_used_date])}] if {
	input.resource_type == "iam-role"
	not excluded
	is_string(input.last_used_date)
	older_than_limit(input.last_used_date)
}

violation[{"id": "role_never_used", "remarks": sprintf("role created %s and never used", [input.create_date])}] if {
	input.resource_type == "iam-role"
	not excluded
	not is_string(input.last_used_date)
	older_than_limit(input.create_date)
}

title := "IAM roles unused for longer than the limit must be reviewed"
description := "A role that has not been assumed for more than max_role_unused_days, or never assumed since it was created that long ago, is flagged for removal. Service-linked roles are passed when exclude_service_linked_roles is true, because AWS manages them."

risk_templates := [{
	"name": "Unused IAM role",
	"title": "IAM role has not been used within the review period",
	"statement": "Unused roles keep their permissions and trust relationships indefinitely. They widen the attack surface, are rarely reviewed, and often trust accounts or identities that no longer need access.",
	"likelihood_hint": "low",
	"impact_hint": "moderate",
	"violation_ids": ["role_unused", "role_never_used"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-269",
		"title": "Improper Privilege Management",
		"url": "https://cwe.mitre.org/data/definitions/269.html",
	}],
	"remediation": {
		"title": "Confirm and remove unused roles",
		"description": "Check with the role's owner whether it is still needed; delete roles that are not, or document why a rarely used role (for example break-glass) must remain.",
		"tasks": [
			{"title": "Identify the role's owner from its tags or IaC"},
			{"title": "Check CloudTrail for AssumeRole events on the role"},
			{"title": "Delete the role, or record the exception"},
		],
	},
}]
