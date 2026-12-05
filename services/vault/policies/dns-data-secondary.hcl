# dns-data-secondary: the data plane's secondaries, dc-srv-01 and dc-srv-02 (docs/02
# §5.3, §5.10). Only the transfer key; never the executor's update key. The AppRole is
# bound to their management addresses, 10.255.0.10 and 10.255.0.11.
path "secret/data/lab/dns/data-xfr" { capabilities = ["read"] }
