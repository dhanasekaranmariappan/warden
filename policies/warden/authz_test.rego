package warden.authz_test

import rego.v1

import data.warden.authz

# Base input: analyst anita, active medium-risk finance assistant, internal email.
base := {
	"principal": {
		"user": {"sub": "u-anita", "username": "anita", "roles": ["analyst"]},
		"agent": {
			"id": "finance-assistant", "status": "active", "risk_level": "medium",
			"owner_sub": "u-sara", "allowed_tools": ["read_file", "query_customers", "send_email"],
		},
		"chain": [
			{"type": "user", "id": "u-anita"},
			{"type": "agent", "id": "finance-assistant", "status": "active",
			 "allowed_tools": ["read_file", "query_customers", "send_email"]},
		],
	},
	"action": {"tool": "send_email", "side_effect": "external", "params": {}, "params_sha256": "abc"},
	"context": {
		"data_classification": "internal",
		"guardrails": {"pii_entities": [], "injection_score": 0.0},
		"recipient_domains": ["warden.local"],
		"internal_domains": ["warden.local"],
	},
	"approval": null,
}

personal_external := object.union(base, {"context": object.union(base.context, {
	"data_classification": "personal",
	"recipient_domains": ["example.org"],
})})

test_internal_email_allowed if {
	authz.decision.effect == "allow" with input as base
}

test_personal_data_external_needs_approval if {
	d := authz.decision with input as personal_external
	d.effect == "require_approval"
	d.required_role == "manager"
	"personal data leaving the organisation" in d.reasons
}

test_valid_approval_allows if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-marko", "approver_roles": ["manager"], "params_sha256": "abc",
	}})
	authz.decision.effect == "allow" with input as inp
}

test_self_approval_denied if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-anita", "approver_roles": ["manager"], "params_sha256": "abc",
	}})
	authz.decision.effect == "deny" with input as inp
}

test_tampered_params_after_approval_denied if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-marko", "approver_roles": ["manager"], "params_sha256": "DIFFERENT",
	}})
	authz.decision.effect == "deny" with input as inp
}

test_approver_without_role_denied if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-olli", "approver_roles": ["auditor"], "params_sha256": "abc",
	}})
	authz.decision.effect == "deny" with input as inp
}

test_suspended_agent_denied if {
	inp := object.union(base, {"principal": object.union(base.principal, {
		"agent": object.union(base.principal.agent, {"status": "suspended"}),
	})})
	d := authz.decision with input as inp
	d.effect == "deny"
	"agent is not active" in d.reasons
}

test_tool_not_allow_listed_denied if {
	inp := object.union(base, {"action": object.union(base.action, {"tool": "delete_records"})})
	authz.decision.effect == "deny" with input as inp
}

test_restricted_data_external_denied_even_with_approval if {
	inp := object.union(base, {
		"context": object.union(base.context, {"data_classification": "restricted", "recipient_domains": ["example.org"]}),
		"approval": {"approver_sub": "u-marko", "approver_roles": ["manager"], "params_sha256": "abc"},
	})
	authz.decision.effect == "deny" with input as inp
}

test_high_injection_score_denied if {
	inp := object.union(base, {"context": object.union(base.context, {
		"guardrails": {"pii_entities": [], "injection_score": 0.9},
	})})
	authz.decision.effect == "deny" with input as inp
}

test_chain_too_long_denied if {
	a := {"type": "agent", "id": "x", "status": "active", "allowed_tools": ["send_email"]}
	inp := object.union(base, {"principal": object.union(base.principal, {
		"chain": [{"type": "user", "id": "u-anita"}, a, a, a],
	})})
	authz.decision.effect == "deny" with input as inp
}

test_suspended_agent_in_chain_denied if {
	inp := object.union(base, {"principal": object.union(base.principal, {"chain": [
		{"type": "user", "id": "u-anita"},
		{"type": "agent", "id": "research-assistant", "status": "suspended", "allowed_tools": ["send_email"]},
		base.principal.chain[1],
	]})})
	authz.decision.effect == "deny" with input as inp
}

test_auditor_cannot_trigger_external_action if {
	inp := object.union(base, {"principal": object.union(base.principal, {
		"user": {"sub": "u-olli", "username": "olli", "roles": ["auditor"]},
	})})
	authz.decision.effect == "deny" with input as inp
}

test_medium_injection_needs_approval if {
	inp := object.union(base, {"context": object.union(base.context, {
		"guardrails": {"pii_entities": [], "injection_score": 0.6},
	})})
	authz.decision.effect == "require_approval" with input as inp
}

test_high_risk_agent_write_needs_approval if {
	inp := object.union(base, {"principal": object.union(base.principal, {
		"agent": object.union(base.principal.agent, {"risk_level": "high"}),
	})})
	authz.decision.effect == "require_approval" with input as inp
}

test_read_only_by_auditor_allowed if {
	inp := object.union(base, {
		"principal": object.union(base.principal, {"user": {"sub": "u-olli", "username": "olli", "roles": ["auditor"]}}),
		"action": {"tool": "read_file", "side_effect": "read", "params": {}, "params_sha256": "x"},
	})
	authz.decision.effect == "allow" with input as inp
}

test_manager_can_decide_someone_elses_approval if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-marko", "approver_roles": ["manager"], "params_sha256": "abc",
	}})
	authz.can_decide_approval with input as inp
}

test_requester_cannot_decide_own_approval if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-anita", "approver_roles": ["manager"], "params_sha256": "abc",
	}})
	not authz.can_decide_approval with input as inp
}

test_auditor_cannot_decide_approvals if {
	inp := object.union(personal_external, {"approval": {
		"approver_sub": "u-olli", "approver_roles": ["auditor"], "params_sha256": "abc",
	}})
	not authz.can_decide_approval with input as inp
}
