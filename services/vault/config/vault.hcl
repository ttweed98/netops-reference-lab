# Vault server configuration (design doc §4.2).
#
# Sources: HashiCorp Vault docs, integrated storage (raft) and TCP listener;
# NSA Network Infrastructure Security Guidance (encrypt management traffic).

ui            = false
disable_mlock = true   # strongly recommended with integrated storage

api_addr     = "https://10.255.100.51:8200"
cluster_addr = "https://10.255.100.51:8201"

storage "raft" {
  path    = "/vault/file"
  node_id = "vault-01"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/vault/tls/vault.pem"
  tls_key_file    = "/vault/tls/vault.key"
  tls_min_version = "tls12"
}
