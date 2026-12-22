# dataflow
smartdns(replace dnsmasq, :53) ->  gooddns (: 5353)


# config
````  
bind [::]:5353
bind-tcp [::]:5353

server a.b.c.d -group cn
server e.f.g.h -group cn
server 8.8.8.8 -group foreign -drop-ipv6
server 1.1.1.1 -group foreign -drop-ipv6

# add ip to nfset
nftset foreign #4:ip#bypass#netbird

domain-list foreign https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt -file /opt/gooddns/proxy-list.txt -refresh 24h

# mixed list
domain-list mixed /opt/gooddns/custom-domains.txt

chnroute-file /opt/gooddns/china_ip_list.txt
chnroute-refresh 24h

#disabled cache
cache-size 0
cache-max-ttl 600
upstream-timeout 2s
max-inflight 512
log-level error

query-log-file /tmp/gooddns.fifo
````