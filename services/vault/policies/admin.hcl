# admin: the named human operator (userpass login). Manages lab secrets and
# issues AppRole credentials. Cannot change policies or auth methods: that
# needs a root token generated with a quorum of unseal keys.
path "secret/data/lab/*" {
  capabilities = ["create", "read", "update", "patch", "delete", "list"]
}
path "secret/metadata/lab/*" {
  capabilities = ["read", "list", "delete"]
}
path "auth/approle/role/+/role-id" {
  capabilities = ["read"]
}
path "auth/approle/role/+/secret-id" {
  capabilities = ["update"]
}
