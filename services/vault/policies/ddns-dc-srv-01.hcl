# ddns-dc-srv-01: the Kea DDNS daemon (D2) beside the Kea primary on dc-srv-01 (docs/02 §5.12).
# At start it reads its own TSIG key and nothing else; the key signs its RFC 2136 updates
# to the data plane's hidden primary, whose update-policy limits it to DHCP clients' names.
# The AppRole is bound to dc-srv-01's management address, 10.255.0.10.
path "secret/data/lab/dns/data-ddns-dc-srv-01" { capabilities = ["read"] }
