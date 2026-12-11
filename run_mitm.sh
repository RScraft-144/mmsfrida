#!/bin/sh
cd /home/rscraft/mms_capture2
exec mitmdump --mode regular@8000 --mode transparent@8001 \
  -s mms_dump_addon.py -s sni_route.py \
  --set connection_strategy=lazy \
  -w /home/rscraft/mms_capture2/flows2.mitm \
  > /home/rscraft/mms_capture2/mitmproxy2.log 2>&1
