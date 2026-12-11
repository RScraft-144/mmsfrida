#!/bin/sh
for p in $(pgrep -x mitmdump); do kill "$p"; done
sleep 1
