# dns-data-primary: the data plane's hidden primary, dc-ns-01 (docs/02 §5.3, §5.10, §5.12).
# At start it reads the transfer key (transfers and NOTIFY to the secondaries), the
# executor's update key (to verify the executor's RFC 2136 updates and zone reads) and
# each Kea server's DDNS key (to verify D2's updates; its update-policy limits each key
# to DHCP clients' names).
# The AppRole is bound to dc-ns-01's management address, 10.255.0.12.
path "secret/data/lab/dns/data-xfr"            { capabilities = ["read"] }
path "secret/data/lab/dns/data-executor"       { capabilities = ["read"] }
path "secret/data/lab/dns/data-ddns-dc-srv-01" { capabilities = ["read"] }
path "secret/data/lab/dns/data-ddns-dc-srv-02" { capabilities = ["read"] }
