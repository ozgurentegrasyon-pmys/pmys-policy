#!/bin/sh
set -eu
python manage.py migrate --noinput
python manage.py bootstrap_policy
python manage.py collectstatic --noinput
exec "$@"
