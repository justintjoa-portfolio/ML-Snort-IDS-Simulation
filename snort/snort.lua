HOME_NET = '172.29.0.0/24'
EXTERNAL_NET = 'any'

include '/home/snorty/snort3/etc/snort/snort_defaults.lua'

stream = {}
stream_tcp = {}
http_inspect = {}

wizard = default_wizard

binder =
{
    {
        when = {
            proto = 'tcp',
            ports = '8080',
            role = 'server'
        },
        use = {
            type = 'http_inspect'
        }
    },

    {
        use = {
            type = 'wizard'
        }
    }
}

search_engine =
{
    search_method = 'ac_bnfa'
}

detection = {}

ips =
{
    variables = default_variables,

    rules = [[
        include /usr/local/etc/snort/rules/snort3-community.rules
        include /usr/local/etc/snort/rules/local.rules
    ]]
}

alert_json =
{
    file = true,

    fields = [[
        timestamp
        pkt_num
        ip_id
        proto
        pkt_len
        ip_len
        ttl
        dir
        src_addr
        src_port
        dst_addr
        dst_port
        tcp_flags
        rule
        gid
        sid
        rev
        action
        msg
        class
    ]]
}