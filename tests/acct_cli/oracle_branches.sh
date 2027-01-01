# Append to the guarded fixture functions in oracle_shadow.sh, before its first start.
# All operands are synthetic. No credentials, paths into the host or interactive input.
start chage
one 04 missing-short -l -i absent
one 04 missing-long --list --iso8601 absent
one 06 missing-short -l absent
one 06 missing-long --list absent
start groupadd
one 04 malformed-short -K GID_MIN trial
one 04 malformed-long --key GID_MIN trial
start useradd
one 00 duplicate leaf
one 04 relative-short -d relative oak
one 04 relative-long --home-dir relative oak
one 16 conflict-short -M -m oak
one 16 conflict-long --no-create-home --create-home oak
start userdel
one 00 missing absent
start usermod
one 04 relative-short -d relative leaf
one 04 relative-long --home relative leaf
echo 'PASS SHADOW-BRANCHES'
