# Who may do what. Edit data.json to change roles; edit this file to change logic.
# The firewall sends:  {"user": {"id", "role"}, "tool_calls": [{"name", "arguments"}]}
# and gets back:       {"allow": bool, "deny": ["reason", ...]}
package firewall.authz

import rego.v1

default allow := false

allow if count(deny) == 0

# Unknown role: nothing is allowed.
deny contains msg if {
	not data.roles[input.user.role]
	msg := sprintf("unknown role %q", [input.user.role])
}

# Tool allowlist per role (LLM06 excessive agency).
deny contains msg if {
	some call in input.tool_calls
	not call.name in data.roles[input.user.role].tools
	msg := sprintf("role %q may not call tool %q", [input.user.role, call.name])
}

# Data scope: roles with scope "own" may only touch their own records.
deny contains msg if {
	some call in input.tool_calls
	some key in data.scope_keys
	owner := call.arguments[key]
	data.roles[input.user.role].scope == "own"
	owner != input.user.id
	msg := sprintf("%q may only access their own data, not %q", [input.user.id, owner])
}

# RAG scope (LLM08): documents retrieved for a request must belong to the
# user (or be public) when the role is limited to its own data. The firewall
# drops the documents listed here instead of sending them to the model.
denied_docs contains doc.doc_id if {
	some doc in input.retrieved
	data.roles[input.user.role].scope == "own"
	doc.owner != input.user.id
	doc.owner != "public"
}
