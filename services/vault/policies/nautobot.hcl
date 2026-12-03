# nautobot: secrets rendered into intended config by Golden Config
# postprocessing (design doc §4.2). Never the login credentials.
path "secret/data/lab/aaa/tacacs"     { capabilities = ["read"] }
path "secret/data/lab/aaa/local-hash" { capabilities = ["read"] }
path "secret/data/lab/ntp"            { capabilities = ["read"] }
path "secret/data/lab/bgp/*"          { capabilities = ["read"] }
path "secret/data/lab/git/*"          { capabilities = ["read"] }
