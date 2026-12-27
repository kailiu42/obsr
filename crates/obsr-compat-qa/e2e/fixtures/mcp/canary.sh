#!/bin/sh
printf 'Authorization: %s %s\n' Bearer 'obsr-mcp-canary-token-33d6eeaf6c01776beb36'
printf -- '-----%s PRIVATE KEY-----\n%s\n-----%s PRIVATE KEY-----\n' \
    BEGIN 'b2Jzci1tY3AtY2FuYXJ5LXBlbS1ub3QtYS1rZXk=' END
