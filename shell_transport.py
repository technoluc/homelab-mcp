"""Exact-byte transport for scripts too large for portable SSH argv."""
import hashlib
import json
import os
import re

# Compatibility threshold, not an accepted-script size limit.
INLINE_BYTES = 16384
TRANSPORT = "verified_file_v1"
# JSON/JavaScript's exact integer range, not a workload duration policy.
MAX_EXACT_TIMEOUT = 2**53-1
TIMEOUT_POLICY_ENV = 'HOMELAB_SHELL_MAX_TIMEOUT_SECONDS'


def validate_timeout(seconds):
    if type(seconds) is not int or not 1 <= seconds <= MAX_EXACT_TIMEOUT:
        raise ValueError('Shell timeout must be a positive exact integer in seconds')
    return seconds


def parse_timeout(value):
    if not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,15}', value):
        raise ValueError('Expected canonical positive shell timeout string')
    return validate_timeout(int(value))


def request_timeout(seconds):
    """Owner policy applies to new preparations, never rewrites stored scope."""
    seconds = validate_timeout(seconds)
    raw = os.getenv(TIMEOUT_POLICY_ENV, '0')
    ceiling = 0 if raw == '0' else parse_timeout(raw)
    if ceiling and seconds > ceiling:
        raise ValueError('Shell timeout exceeds configured owner policy')
    return seconds

# This script is constant. All variable fields are positional arguments.
# The final copy is created by the execution identity, including under sudo.
STAGE = r'''set -eu
umask 077
interpreter=$1
bytes=$2
expected=$3
source=$4
dir=$(mktemp -d /tmp/homelab-script.XXXXXXXX) || exit 125
trap 'rm -f "$dir/script"; rmdir "$dir"' 0
trap 'exit 125' 1 2 15
if [ "$source" = stdin ]; then
    cat > "$dir/script"
else
    cat "$source" > "$dir/script"
fi
actual_bytes=$(wc -c < "$dir/script")
actual_hash=$(sha256sum "$dir/script")
if [ "$actual_bytes" -ne "$bytes" ] || [ "${actual_hash%% *}" != "$expected" ]; then
    printf '%s\n' 'Script transport verification failed; nothing executed' >&2
    exit 125
fi
"$interpreter" "$dir/script" </dev/null'''

# On password-backed sudo hosts, receive the password and script separately.
# sudo never reads from the stream containing script bytes. The privileged
# stage re-copies and verifies the full payload before interpreting any bytes.
PASSWORD_STAGE = r'''set -eu
umask 077
IFS= read -r password || exit 125
dir=$(mktemp -d /tmp/homelab-ingress.XXXXXXXX) || exit 125
trap 'rm -f "$dir/script"; rmdir "$dir"' 0
trap 'exit 125' 1 2 15
cat > "$dir/script"
printf '%s\n' "$password" | sudo -k -S -p '' -- sh -c "$1" homelab-stage "$2" "$3" "$4" "$dir/script"'''


def describe(script):
    if not isinstance(script, str) or not script.strip() or '\x00' in script:
        raise ValueError('Invalid script')
    raw = script.encode('utf-8')
    return {"script_bytes": len(raw), "script_sha256": hashlib.sha256(raw).hexdigest()}


def fingerprint(host, interpreter, payload):
    evidence = describe(payload['script'])
    if (payload.get('script_transport') != TRANSPORT or
            interpreter not in ('bash', 'sh') or
            type(payload.get('elevate')) is not bool or
            type(payload.get('timeout')) is not int):
        raise ValueError('Invalid streamed shell scope')
    material = [host, interpreter, payload['elevate'], payload['timeout'], TRANSPORT, evidence]
    return hashlib.sha256(json.dumps(material, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def stream_command(interpreter, script, *, password_sudo=False):
    evidence = describe(script)
    if interpreter not in ('bash', 'sh'):
        raise ValueError('Invalid script interpreter')
    scope = [interpreter, str(evidence['script_bytes']), evidence['script_sha256']]
    if password_sudo:
        return ['sh', '-c', PASSWORD_STAGE, 'homelab-ingress', STAGE, *scope]
    return ['sh', '-c', STAGE, 'homelab-stage', *scope, 'stdin']


# Presentation window, not a script size limit. Original UTF-8 bytes stay authoritative.
REVIEW_PAGE_BYTES = 4096


def review_pages(script):
    raw=script.encode('utf-8')
    pages=[]
    start=0
    while start<len(raw):
        end=min(start+REVIEW_PAGE_BYTES,len(raw))
        if end<len(raw):
            while raw[end]&0xc0==0x80: end-=1
            if raw[end-1:end+1]==b'\r\n': end-=1
        pages.append((start,end))
        start=end
    return raw,pages
