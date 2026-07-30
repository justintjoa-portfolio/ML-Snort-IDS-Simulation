HOME_NET = '172.29.0.0/24'
EXTERNAL_NET = '172.28.0.0/24'

ips =
{
  variables = default_variables,
  rules = [[ include /etc/snort/rules/local.rules ]]
}

alert_json =
{
  file = true,
  fields = 'timestamp pkt_num proto src_addr src_port dst_addr dst_port rule action msg'
}

stream = {}
stream_tcp = {}
http_inspect = {}
