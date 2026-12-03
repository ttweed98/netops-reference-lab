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

# Root token generation (Vault 2.0+ requires a token for these endpoints, in
# addition to a quorum of unseal keys). The admin can start, progress and
# cancel a ceremony; it still needs 2 of 3 unseal keys to finish one.
path "sys/generate-root/attempt" {
  capabilities = ["read", "update", "delete", "sudo"]
}
path "sys/generate-root/update" {
  capabilities = ["update", "sudo"]
}
