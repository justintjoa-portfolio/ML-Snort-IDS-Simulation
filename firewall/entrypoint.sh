#!/bin/sh
set -eu
mkdir -p /results

# A routed L3 firewall. No NAT: source addresses remain visible to the IDS.
iptables -F
iptables -t nat -F
iptables -P INPUT DROP
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Permit only HTTP from the outside test network to the protected app.
iptables -A FORWARD -s 172.28.0.0/24 -d 172.29.0.10/32 \
  -p tcp --dport 8080 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
iptables -A FORWARD -s 172.29.0.10/32 -d 172.28.0.0/24 \
  -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED -j ACCEPT

# Log policy drops for experiment accounting.
iptables -A FORWARD -j LOG --log-prefix "LAB_FW_DROP " --log-level 6

echo "firewall_ready $(date -Iseconds)" > /results/firewall_ready.txt
exec sleep infinity
