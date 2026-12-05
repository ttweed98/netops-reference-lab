# dns-mgmt-primary: the management plane's hidden primary, ns-mgmt-pri (docs/02 §5.3, §5.10).
# At start it reads the two TSIG keys it must know: the transfer key (to sign zone
# transfers and NOTIFY to the secondaries) and the executor's update key (to verify
# the executor's RFC 2136 updates and zone reads). Nothing else.
path "secret/data/lab/dns/mgmt-xfr"      { capabilities = ["read"] }
path "secret/data/lab/dns/mgmt-executor" { capabilities = ["read"] }
