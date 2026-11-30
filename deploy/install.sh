#!/bin/bash
# Install the gooddns traffic split script and units.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
systemd=/etc/systemd/system

install -o root -g root -m 0755 "$here/gooddns-split" /usr/local/bin/gooddns-split

for unit in \
    gooddns-split.service \
    gooddns-split-refresh.service \
    gooddns-split-refresh.timer \
    gooddns-split-drift.service \
    gooddns-split-drift.timer
do
    install -o root -g root -m 0644 "$here/systemd/$unit" "$systemd/$unit"
done

install -d -o root -g root -m 0755 "$systemd/gooddns.service.d"
install -o root -g root -m 0644 \
    "$here/systemd/gooddns.service.d-split.conf" \
    "$systemd/gooddns.service.d/split.conf"

if [ ! -e /etc/gooddns-split.conf ]; then
    install -o root -g root -m 0644 \
        "$here/gooddns-split.conf.example" /etc/gooddns-split.conf
    echo "created /etc/gooddns-split.conf; set client_cmd before enabling"
fi

systemctl daemon-reload
echo "installed"
echo "enable with: systemctl enable --now gooddns-split.service gooddns-split-refresh.timer gooddns-split-drift.timer"
