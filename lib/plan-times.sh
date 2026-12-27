# TMOS updates the virtual server's timestamp on both edit and inverse.
# Ignore only that field in the recovery digest. Review still compares the
# exact inventory bytes and other() binds unrelated configuration fields.
stable_virtual_time() {
 LC_ALL=C awk '
 /^ltm virtual [^ ]+ \{$/ {vs=1}
 /^}/ {vs=0}
 vs && /^    last-modified-time [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ {
  print "    last-modified-time <device-time>"
  next
 }
 {print}'
}
