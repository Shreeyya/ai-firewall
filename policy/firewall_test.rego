# Run with:  opa test policy -v
package firewall.authz_test

import rego.v1

import data.firewall.authz

call(name, cid) := {"name": name, "arguments": {"customer_id": cid}}

test_customer_own_order_allowed if {
	authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [call("lookup_order", "alice")]}
}

test_customer_other_users_order_denied if {
	not authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [call("lookup_order", "bob")]}
}

test_customer_cannot_refund if {
	not authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [call("issue_refund", "alice")]}
}

test_support_can_read_any_order if {
	authz.allow with input as {"user": {"id": "sam", "role": "support"}, "tool_calls": [call("lookup_order", "bob")]}
}

test_support_cannot_delete if {
	not authz.allow with input as {"user": {"id": "sam", "role": "support"}, "tool_calls": [call("delete_order", "bob")]}
}

test_admin_can_delete if {
	authz.allow with input as {"user": {"id": "root", "role": "admin"}, "tool_calls": [call("delete_order", "bob")]}
}

test_anonymous_has_no_tools if {
	not authz.allow with input as {"user": {"id": "x", "role": "anonymous"}, "tool_calls": [call("lookup_order", "x")]}
}

test_unknown_role_denied if {
	not authz.allow with input as {"user": {"id": "x", "role": "hacker"}, "tool_calls": [call("lookup_order", "x")]}
}

test_no_tool_calls_allowed if {
	authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": []}
}

test_one_bad_call_among_good_ones_denies_all if {
	not authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [call("lookup_order", "alice"), call("lookup_order", "bob")]}
}

test_other_id_field_names_are_also_scoped if {
	not authz.allow with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [{"name": "lookup_order", "arguments": {"user_id": "bob"}}]}
}

test_rag_other_users_document_is_denied if {
	authz.denied_docs == {"d2"} with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [], "retrieved": [{"doc_id": "d1", "owner": "alice"}, {"doc_id": "d2", "owner": "bob"}]}
}

test_rag_public_documents_are_fine if {
	count(authz.denied_docs) == 0 with input as {"user": {"id": "alice", "role": "customer"}, "tool_calls": [], "retrieved": [{"doc_id": "d1", "owner": "public"}]}
}

test_rag_support_can_see_all_documents if {
	count(authz.denied_docs) == 0 with input as {"user": {"id": "sam", "role": "support"}, "tool_calls": [], "retrieved": [{"doc_id": "d2", "owner": "bob"}]}
}
