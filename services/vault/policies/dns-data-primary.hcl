# dns-data-primary: the data plane's hidden primary, dc-ns-01 (docs/02 §5.3, §5.10).
# At start it reads the transfer key (transfers and NOTIFY to the secondaries) and the
# executor's update key (to verify the executor's RFC 2136 updates and zone reads).
# The AppRole is bound to dc-ns-01's management address, 10.255.0.12.
path "secret/data/lab/dns/data-xfr"      { capabilities = ["read"] }
path "secret/data/lab/dns/data-executor" { capabilities = ["read"] }
