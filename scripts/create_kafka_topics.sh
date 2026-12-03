#!/bin/sh
set -e

BOOTSTRAP="${KAFKA_BOOTSTRAP_SERVERS:-kafka:29092}"
TOPICS="suricata.eve zeek.conn zeek.ssl zeek.dns zeek.http flows.raw alerts.raw alerts.fused model.retrain"

for topic in $TOPICS; do
  kafka-topics --bootstrap-server "$BOOTSTRAP" --create --if-not-exists --topic "$topic" --partitions 4 --replication-factor 1
done
