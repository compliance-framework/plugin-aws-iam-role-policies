# METADATA
# title: IAM role trust policies must only trust known principals
# description: A role's trust policy must not let any AWS principal ("*") or any federated identity assume it without conditions, and may only trust other AWS accounts listed in trusted_account_ids. Deny statements are not evaluated.
# custom:
#   controls:
#     - ctrl-cc6-1-014
#     - ctrl-cc6-2-011
#     - ctrl-cc6-3-003
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_untrusted_role_trust

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

allow_statements contains s if {
	some s in input.trust_policy.statements
	s.effect == "Allow"
}

aws_principals(s) := object.get(object.get(s, "principals", {}), "aws", [])

federated_principals(s) := object.get(object.get(s, "principals", {}), "federated", [])

# The account that owns an AWS principal: field 5 of an ARN, or a bare account ID.
principal_account(p) := parts[4] if {
	parts := split(p, ":")
	count(parts) >= 5
}

principal_account(p) := p if regex.match(`^[0-9]{12}$`, p)

violation[{"id": "wildcard_principal_without_condition", "remarks": "trust policy allows any AWS principal with no condition"}] if {
	input.resource_type == "iam-role"
	some s in allow_statements
	"*" in aws_principals(s)
	not s.has_conditions == true
}

violation[{"id": "untrusted_account_principal", "remarks": sprintf("trusts account %s, which is not in trusted_account_ids", [account])}] if {
	input.resource_type == "iam-role"
	some s in allow_statements
	some p in aws_principals(s)
	account := principal_account(p)
	account != input.account_id
	not account in data.trusted_account_ids # regal ignore:unresolved-reference
}

violation[{"id": "federated_principal_without_condition", "remarks": sprintf("federated principal %s with no condition", [p])}] if {
	input.resource_type == "iam-role"
	some s in allow_statements
	some p in federated_principals(s)
	not s.has_conditions == true
}

title := "IAM role trust policies must only trust known principals"
description := "A role's trust policy must not let any AWS principal (\"*\") or any federated identity assume it without conditions, and may only trust other AWS accounts listed in trusted_account_ids. Deny statements are not evaluated."

risk_templates := [{
	"name": "IAM role trusts unknown principals",
	"title": "IAM role can be assumed by principals outside the trusted set",
	"statement": "An over-broad trust policy lets identities outside the organisation assume the role and use all of its permissions. A federated trust without conditions (such as a GitHub OIDC trust without a sub condition) lets any repository or tenant of that provider in.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": [
		"wildcard_principal_without_condition",
		"untrusted_account_principal",
		"federated_principal_without_condition",
	],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-284",
			"title": "Improper Access Control",
			"url": "https://cwe.mitre.org/data/definitions/284.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1199",
			"title": "Trusted Relationship",
			"url": "https://attack.mitre.org/techniques/T1199/",
		},
	],
	"remediation": {
		"title": "Narrow the role's trust policy",
		"description": "Name the exact principals that may assume the role, add conditions (aws:PrincipalOrgID, sts:ExternalId, OIDC sub and aud) where a broad principal is needed, and add legitimately trusted accounts to trusted_account_ids.",
		"tasks": [
			{"title": "Replace \"*\" principals with specific account or role ARNs, or add an aws:PrincipalOrgID condition"},
			{"title": "Add sub and aud conditions to every OIDC federated trust"},
			{"title": "Require sts:ExternalId for third-party account trusts"},
			{"title": "Add approved partner accounts to trusted_account_ids in the agent's policy_data"},
		],
	},
}]
