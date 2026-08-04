# Snort 3 enterprise-style drop-in

This uses the deployment pattern commonly used in organizations:

1. A maintained vendor/community rule feed.
2. A small, separate `local.rules` file for environment-specific detection.
3. One generated `active.rules` file loaded by Snort.
4. A configuration test before capture begins.

The free Talos Community Rules are a smaller subset of a commercial/registered
enterprise feed, so this is representative of the **deployment method**, while
not claiming the same coverage as a paid enterprise subscription.

## Install

Extract this directory beside your existing `docker-compose.yml`.

Preserve your current Snort configuration:

```bash
cp /path/to/your/snort.lua snort_config_files/snort.lua
```

Download and assemble the current rules:

```bash
chmod +x install-rules.sh validate.sh
./install-rules.sh
```

The script creates:

```text
snort_config_files/community.rules  # maintained upstream feed
snort_config_files/local.rules      # your site/application rules
snort_config_files/active.rules     # generated combination loaded by Snort
```

## Add the service

Either copy the `snort:` service from `docker-compose.snort.yml` into your main
compose file, or run Compose with both files:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.snort.yml \
  --profile snort up -d firewall app attacker snort
```

## Validate first

```bash
./validate.sh
```

## Refresh the feed

```bash
./install-rules.sh
./validate.sh
```

Your `local.rules` is preserved and appended each time. It intentionally has no
ICMP rule, though a narrowly scoped upstream ICMP exploit signature could still
alert on malformed or attack traffic.

## Logs

```bash
tail -f results/alert_fast.txt
```
