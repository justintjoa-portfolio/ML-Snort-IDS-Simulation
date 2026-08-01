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
    search_method = "ac_bnfa"
}

detection =
{
    hyperscan_literals = true
}

ips =
{
    variables = default_variables
}

alert_fast =
{
    file = true,
    packet = false
}

