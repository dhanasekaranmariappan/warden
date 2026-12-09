# Warden starter authorization policy (OPA v1 / Rego v1 syntax).
#
# Query:  POST /v1/data/warden/authz/decision   with the input in docs/ARCHITECTURE.md §5.2
# Result: {"effect": "allow"|"deny"|"require_approval", "reasons": [...], "required_role": "..."}
#
# Principle: the model proposes, policy decides. Deny wins over approval; approval wins over allow.
package warden.authz

import rego.v1

max_chain_depth := 3

high_risk_side_effects := {"write", "external"}

# ---------------------------------------------------------------------------
# Deny rules: any match blocks the action.
# ---------------------------------------------------------------------------

deny contains "agent is not active" if {
	input.principal.agent.status != "active"
}

deny contains msg if {
	not input.action.tool in input.principal.agent.allowed_tools
	msg := sprintf("tool '%s' is not on this agent's allow-list", [input.action.tool])
}

deny contains msg if {
	some link in input.principal.chain
	link.type == "agent"
	link.status != "active"
	msg := sprintf("agent '%s' in the delegation chain is not active", [link.id])
}

deny contains msg if {
	some link in input.principal.chain
	link.type == "agent"
	not input.action.tool in link.allowed_tools
	msg := sprintf("agent '%s' in the delegation chain may not use '%s'", [link.id, input.action.tool])
}

deny contains "delegation chain is too long" if {
	count(input.principal.chain) > max_chain_depth
}

deny contains "possible prompt injection in tool input" if {
	input.context.guardrails.injection_score >= 0.8
}

deny contains "only analysts and managers may use agents with external side effects" if {
	input.action.side_effect in high_risk_side_effects
	not user_has_any_role({"analyst", "manager"})
}

deny contains "restricted data may never leave the organisation" if {
	input.context.data_classification == "restricted"
	count(external_recipients) > 0
}

# An approval is only valid if it is for these exact parameters, from someone else, with the right role.
deny contains "approval does not match the requested parameters" if {
	input.approval != null
	input.approval.params_sha256 != input.action.params_sha256
}

deny contains "approver cannot be the requester" if {
	input.approval != null
	input.approval.approver_sub == input.principal.user.sub
}

deny contains "approver lacks the required role" if {
	input.approval != null
	count(approval_needed) > 0
	not required_role in input.approval.approver_roles
}

# ---------------------------------------------------------------------------
# Approval rules: any match requires a human decision.
# ---------------------------------------------------------------------------

approval_needed contains "personal data leaving the organisation" if {
	input.context.data_classification == "personal"
	count(external_recipients) > 0
}

approval_needed contains "high-risk agent performing a write or external action" if {
	input.principal.agent.risk_level == "high"
	input.action.side_effect in high_risk_side_effects
}

approval_needed contains "medium injection risk in tool input" if {
	input.context.guardrails.injection_score >= 0.5
	input.context.guardrails.injection_score < 0.8
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

required_role := "manager"

external_recipients contains d if {
	some d in object.get(input.context, "recipient_domains", [])
	not d in object.get(input.context, "internal_domains", [])
}

user_has_any_role(roles) if {
	some r in input.principal.user.roles
	r in roles
}

approved if {
	input.approval != null
	input.approval.params_sha256 == input.action.params_sha256
	input.approval.approver_sub != input.principal.user.sub
	required_role in input.approval.approver_roles
}

# ---------------------------------------------------------------------------
# Who may decide (approve or reject) a pending action.
# Query: POST /v1/data/warden/authz/can_decide_approval  (same input, approval filled in)
# ---------------------------------------------------------------------------

default can_decide_approval := false

can_decide_approval if {
	input.approval != null
	input.approval.approver_sub != input.principal.user.sub
	required_role in input.approval.approver_roles
}

# ---------------------------------------------------------------------------
# Final decision (mutually exclusive branches)
# ---------------------------------------------------------------------------

default decision := {"effect": "deny", "reasons": ["no decision rule matched"], "required_role": ""}

decision := {"effect": "deny", "reasons": sort([r | some r in deny]), "required_role": ""} if {
	count(deny) > 0
}

decision := {"effect": "require_approval", "reasons": sort([r | some r in approval_needed]), "required_role": required_role} if {
	count(deny) == 0
	count(approval_needed) > 0
	not approved
}

decision := {"effect": "allow", "reasons": allow_reasons, "required_role": ""} if {
	count(deny) == 0
	count(approval_needed) == 0
}

decision := {"effect": "allow", "reasons": allow_reasons, "required_role": ""} if {
	count(deny) == 0
	count(approval_needed) > 0
	approved
}

allow_reasons := ["approved by human"] if approved

allow_reasons := ["all policy checks passed"] if not approved
