#!/bin/sh
# Healthy when this server answers SOA for every zone in its rendered zone list.
set -eu
for z in $(cat /etc/bind/rendered/zones.txt); do
    dig +short +time=2 +tries=1 @"$DNS_IP" SOA "$z" | grep -q . || exit 1
done
