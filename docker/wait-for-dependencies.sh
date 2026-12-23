#!/usr/bin/env bash

# We use this file instead of docker-compose depends_on mechanism as depends_on is not taken
# into account on restarts.

# Keep in sync with assert_supported_landlock_abi() in artemis/sandboxing.py.
# This file is mounted into certpl/karton-system and certpl/karton-dashboard,
# which don't contain the artemis package, hence the duplication.
python3 -c '
import ctypes, sys
libc = ctypes.CDLL(None)
libc.syscall.restype = ctypes.c_long
abi = libc.syscall(444, None, 0, 1)
if abi < 4:
    sys.stderr.write(f"unsupported Landlock ABI {abi}, supported is >= 4\n")
    sys.exit(1)
sys.exit(0)
'
landlock_check_status=$?
if [ "$landlock_check_status" -ne 0 ]; then
    exit "$landlock_check_status"
fi

/wait-for-it.sh --quiet --timeout=30 -h s3mock -p 9090
/wait-for-it.sh --quiet --timeout=30 -h redis -p 6379
if [[ -n "$POSTGRES_CONN_STR" ]]; then
    /wait-for-it.sh --quiet --timeout=30 -h postgres -p 5432
elif [[ "$*" == *artemis.modules.* ]]; then
    /wait-for-it.sh --quiet --timeout=30 -h scanner-db -p 8000
elif [[ "$*" == *artemis.reporting.* ]]; then
    /wait-for-it.sh --quiet --timeout=30 -h reporting-db -p 8000
fi

exec "$@"
