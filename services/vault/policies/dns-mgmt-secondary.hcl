# dns-mgmt-secondary: the management plane's two secondaries, ns-mgmt-01/02
# (docs/02 §5.3, §5.10). They need only the transfer key to pull the zones from the
# hidden primary; they can never read the executor's update key.
path "secret/data/lab/dns/mgmt-xfr" { capabilities = ["read"] }
