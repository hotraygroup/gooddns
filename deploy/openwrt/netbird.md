# firewall
- zone: nbn (as same as wan)
- rule: lan -> forward -> nbn

# hook
- /etc/hotplug.d/iface/99-netbird
```
#!/bin/sh


[ "$ACTION" = ifup -o "$ACTION" = ifupdate ] || exit 0
[ "$ACTION" = ifupdate -a -z "$IFUPDATE_ADDRESSES" -a -z "$IFUPDATE_DATA" ] && exit 0
[ "$INTERFACE" = nbn ] || exit 0

#ifup of nbn
/opt/netbird/nftset.sh

logger -t netbird "reset nftable due to $ACTION of $INTERFACE ($DEVICE)"
```

- /opt/netbird/nftset.sh
```
#!/bin/sh

set -e

# insert nfset by gooddns
nft add table ip bypass
nft add set ip bypass netbird { type ipv4_addr\; flags interval\; flags timeout\; timeout 1d\;}
#nft add set ip bypass netbird { type ipv4_addr\; flags interval\;}

nft flush set ip bypass netbird
nft add element ip bypass netbird { 1.1.1.1 timeout 36500d, 8.8.8.8 timeout 36500d}

ip route flush table 100 || true
ip rule del fwmark 0x100 table 100 2>/dev/null
ip route add default via 100.115.x.y table 100   #netbrid exit node
ip rule add fwmark 0x100 table 100
ip route flush cache


nft flush chain ip bypass mark_traffic
nft add chain ip bypass mark_traffic { type filter hook prerouting priority dstnat+1\; policy accept\; }
nft add rule ip bypass mark_traffic ip daddr @netbird meta mark set 0x100 counter

nft flush chain ip bypass mark_output
nft add chain ip bypass mark_output { type route hook output priority mangle\; policy accept\; }
nft add rule ip bypass mark_output ip daddr @netbird meta mark set 0x100 counter

#nft flush chain ip bypass postrouting_mss
#nft add chain ip bypass postrouting_mss '{ type filter hook postrouting priority mangle; policy accept; }'
#nft add rule ip bypass postrouting_mss 'oifname "wt0" tcp flags syn / syn,rst tcp option maxseg size set rt mtu'

#nft flush chain ip bypass prerouting_mss
#nft add chain ip bypass prerouting_mss '{ type filter hook prerouting priority mangle; policy accept; }'
#nft add rule ip bypass prerouting_mss 'iifname "wt0" tcp flags syn,ack / syn,ack,rst tcp option maxseg size gt 1240 tcp option maxseg size set 1240'

wg set wt0 peer cDJc0nzhrD7pOGLSI5... allowed-ips 0.0.0.0/0  #netbird exit node pubkey

/etc/init.d/smartdns restart
```

# tips
- netbird add "-c" "/etc/netbird/config.json"
- cmd: `nft list table ip bypass`、`wg show wt0`、`ip rule`、`ip route show table 100`、`netbird status`
- smartdns config: `serve-expired yes`、`rr-ttl-min 60`、`rr-ttl-max 600`