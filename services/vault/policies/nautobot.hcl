# nautobot: secrets rendered into intended config by Golden Config
# postprocessing (design doc §4.2), and ONE login: svc-backup, the read-only
# account Golden Config's backup job uses (docs/06 B3, B4). Never the executor's,
# the collector's or the local account.
path "secret/data/lab/aaa/tacacs"              { capabilities = ["read"] }
path "secret/data/lab/aaa/local-hash"          { capabilities = ["read"] }
path "secret/data/lab/ntp"                     { capabilities = ["read"] }
path "secret/data/lab/bgp/*"                   { capabilities = ["read"] }
path "secret/data/lab/git/*"                   { capabilities = ["read"] }
path "secret/data/lab/aaa/accounts/svc-backup" { capabilities = ["read"] }
