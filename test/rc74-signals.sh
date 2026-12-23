# Collect only classified signals from bounded local log tails.
# No destinations, timestamps, raw messages or network requests.
export LC_ALL=C
{
 for file in /var/log/ltm /var/log/messages /var/log/liveupdate.log /var/log/software_update.log /var/log/swupdate.log /var/log/{ltm,messages}.{1,2,3,4,5,6,7}.gz; do
  if [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ]; then
   echo SOURCE
   case "$file" in
    *.gz) gzip -cd -- "$file" | tail -c 1048576 ;;
    *) tail -c 1048576 -- "$file" ;;
   esac | sed '1d;s/^/ENTRY /'
  fi
 done
} | awk '
 /^SOURCE$/ {sources++;next}
 /^ENTRY / {
  line=tolower($0)
  if(line !~ /software[ _-]*update|swupdate|updatecheck|sysupdate|phonehome|callhome|webservice[.]f5[.]com|updatecheck[.]f5[.]com|update[.]f5[.]com|downloads[.]f5[.]com/) next
  seen++
  if(line ~ /could not resolve|couldn.t resolve|name or service not known|failure in name resolution|host not found|unknown host|unable to resolve/) dns++
  if(line ~ /connection refused|network is unreachable|no route to host|timed out/) network++
  if(line ~ /certificate verify failed|certificate has expired|ssl connect error/) tls++
 }
 END {print "SIGNALS",sources+0,seen+0,dns+0,network+0,tls+0}'
