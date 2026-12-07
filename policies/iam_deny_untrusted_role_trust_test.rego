package compliance_framework.iam_deny_untrusted_role_trust

stmt(principals, conditions) := {
	"effect": "Allow",
	"actions": ["sts:AssumeRole"],
	"principals": principals,
	"conditions": conditions,
	"has_conditions": count(conditions) > 0,
}

role(statements) := {
	"resource_type": "iam-role",
	"account_id": "111111111111",
	"trust_policy": {"version": "2012-10-17", "statements": statements},
}

test_iam_deny_untrusted_role_trust_pass_service_principal if {
	count(violation) == 0 with input as role([stmt({"service": ["ec2.amazonaws.com"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_pass_same_account if {
	count(violation) == 0 with input as role([stmt({"aws": ["arn:aws:iam::111111111111:role/admin"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_pass_trusted_account if {
	count(violation) == 0 with input as role([stmt({"aws": ["arn:aws:iam::222222222222:root"]}, {})])
		with data.trusted_account_ids as ["222222222222"] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_fail_untrusted_account if {
	violation[{"id": "untrusted_account_principal", "remarks": "trusts account 333333333333, which is not in trusted_account_ids"}] with input as role([stmt({"aws": ["arn:aws:iam::333333333333:root"]}, {})])
		with data.trusted_account_ids as ["222222222222"] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_fail_bare_account_id if {
	count(violation) == 1 with input as role([stmt({"aws": ["333333333333"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_fail_wildcard if {
	violation[{"id": "wildcard_principal_without_condition", "remarks": "trust policy allows any AWS principal with no condition"}] with input as role([stmt({"aws": ["*"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_pass_wildcard_with_org_condition if {
	count(violation) == 0 with input as role([stmt({"aws": ["*"]}, {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_fail_federated_without_condition if {
	count(violation) == 1 with input as role([stmt({"federated": ["arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_pass_federated_with_condition if {
	count(violation) == 0 with input as role([stmt(
		{"federated": ["arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"]},
		{"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/repo:*"}},
	)])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_deny_statements_ignored if {
	count(violation) == 0 with input as role([object.union(stmt({"aws": ["*"]}, {}), {"effect": "Deny"})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}

test_iam_deny_untrusted_role_trust_each_account_counted if {
	count(violation) == 2 with input as role([stmt({"aws": ["arn:aws:iam::333333333333:root", "arn:aws:iam::444444444444:role/x"]}, {})])
		with data.trusted_account_ids as [] # regal ignore:unresolved-reference
}
