package compliance_framework.iam_deny_unused_roles

now := time.parse_rfc3339_ns("2026-12-07T00:00:00Z")

# 90 days before now.
limit_edge := "2026-09-08T00:00:00Z"

role(overrides) := object.union(
	{"resource_type": "iam-role", "is_service_linked": false, "create_date": "2024-01-01T00:00:00Z", "last_used_date": null},
	overrides,
)

test_iam_deny_unused_roles_pass_recently_used if {
	count(violation) == 0 with input as role({"last_used_date": "2026-12-01T00:00:00Z"})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_fail_unused if {
	violation[{"id": "role_unused", "remarks": "role last used 2026-01-01T00:00:00Z"}] with input as role({"last_used_date": "2026-01-01T00:00:00Z"})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_boundary_at_limit_passes if {
	count(violation) == 0 with input as role({"last_used_date": limit_edge})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_boundary_past_limit_fails if {
	count(violation) == 1 with input as role({"last_used_date": "2026-09-07T23:59:59Z"})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_fail_never_used_old_role if {
	violation[{"id": "role_never_used", "remarks": "role created 2024-01-01T00:00:00Z and never used"}] with input as role({})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_pass_never_used_new_role if {
	count(violation) == 0 with input as role({"create_date": limit_edge})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_service_linked_excluded if {
	count(violation) == 0 with input as role({"is_service_linked": true})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as true # regal ignore:unresolved-reference
}

test_iam_deny_unused_roles_service_linked_included_when_configured if {
	count(violation) == 1 with input as role({"is_service_linked": true})
		with time.now_ns as now
		with data.max_role_unused_days as 90 # regal ignore:unresolved-reference
		with data.exclude_service_linked_roles as false # regal ignore:unresolved-reference
}
