sleep(){ :; }
# Local-only model. No commands are sent to a device.
set -o pipefail
mode=PTY
count=0
priority=5
interactive_check(){ echo CLEAN; }
digest(){ sha256sum | awk '{print $1}'; }
listing(){
 echo "prefix $count"
 if [ "$count" = 8 ]; then
  printf 'ltm pool Common/qa_origin {\n    Common/qa_backend_b:8443 {\n        priority-group %s\n    }\n}\n' "$priority"
 fi
}
snapshot(){ echo "17.5.1.6 0.0.25 nominal Standalone $(listing | digest)"; }
first=$(snapshot)
tmsh(){
 case "$*" in
  '-q list ltm pool /Common/qa_origin members') printf 'state up\nstate up\n';;
  '-q show sys ready') printf 'config yes\nlicense yes\nprovision yes\n';;
  '-q show sys failover') echo 'Failover active';;
  '-q list sys provision level') printf 'sys provision asm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n';;
  '-q -c cd /;list net vlan recursive;'*) :;;
  '-q -c cd /; list recursive') listing;;
  '-q -c create '*)
   [ "$count" = "$fail_at" ] && return 1
   [ "$3" = "${create[count]}" ] || return 1
   ((count+=1));;
  '-q -c delete '*)
   [ "$3" = "${remove[8-count]}" ] && [ "$priority" = 5 ] || return 1
   ((count--));;
  '-q -c modify '*)
   if [ "$3" = "$change" ]; then priority=15
   elif [ "$3" = "$undo" ]; then priority=5
   else return 1; fi;;
  *) return 1;;
 esac
}
