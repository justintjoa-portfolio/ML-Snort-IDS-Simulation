#!/bin/sh
set -eu

mkdir -p /results

# Clean existing rules.
iptables -F
iptables -t nat -F

iptables -P INPUT DROP
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

# Traffic addressed to the firewall itself.
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT \
  -m conntrack --ctstate ESTABLISHED,RELATED \
  -j ACCEPT

# Permit ping to the firewall for diagnostics.
iptables -A INPUT \
  -s 172.28.0.0/24 \
  -p icmp --icmp-type echo-request \
  -j ACCEPT

# Permit attacker/test network traffic to the protected app on any port.
iptables -A FORWARD \
  -s 172.28.0.0/24 \
  -d 172.29.0.10/32 \
  -m conntrack --ctstate NEW,ESTABLISHED \
  -j ACCEPT

# Permit response traffic from the protected app.
iptables -A FORWARD \
  -s 172.29.0.10/32 \
  -d 172.28.0.0/24 \
  -m conntrack --ctstate ESTABLISHED,RELATED \
  -j ACCEPT

# Log anything else before the default DROP policy applies.
iptables -A FORWARD \
  -j LOG --log-prefix "LAB_FW_DROP " --log-level 6

echo "firewall_ready $(date -Iseconds)" \
  > /results/firewall_ready.txt

exec sleep infinity