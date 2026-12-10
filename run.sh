#!/bin/bash
# run.sh - start Falco, run one PoC case, stop Falco, print what Falco reported, print a verdict.
# usage (as root, from /var/tmp/falco-poc):
#   ./run.sh <stock|diag> <seccomp-chdir|seccomp-clone|int80|ia32-322>
#     stock  Falco's shipped configuration and the shipped falco_rules.yaml, nothing else
#     diag   the same plus diag.yaml, with rule_matching=all so the stock rule and the diagnostic rules both report
# PoC programs run as POC_UID:POC_GID (default 65534:65534, "nobody").
# FORGE_COMM (default bash) is the process name used in the seccomp-clone and ia32-322 cases.
D=/var/tmp/falco-poc
F=$D/falco-0.45.2-x86_64
MODE=${1:?mode: stock or diag}
CASE=${2:?case}
cd $D || exit 1
AS="setpriv --reuid=${POC_UID:-65534} --regid=${POC_GID:-65534} --clear-groups"
COMM=${FORGE_COMM:-bash}
CTL=$(ls /etc/pam.d | sed -n 1p) # file read by the control step
TST=$(ls /etc/pam.d | sed -n 2p) # file read by the test step
LOG=$D/falco-$MODE-$CASE.log
EXTRA=()
[ "$MODE" = diag ] && EXTRA=(-r $D/diag.yaml -o rule_matching=all)
echo "host: $(uname -r), Falco $($F/usr/bin/falco --version 2>/dev/null | head -1 | awk '{print $3}'), mode=$MODE, case=$CASE"
echo "control file: /etc/pam.d/$CTL   test file: /etc/pam.d/$TST"
echo "--- kernel side (printed by the PoC programs)"

# seccomp-clone: the two target processes are started as root BEFORE Falco, so Falco learns about
# them from its start-up scan of /proc. They wait for SIGUSR1.
if [ "$CASE" = seccomp-clone ]; then
	./poc1 victim /etc/pam.d/$CTL &
	V_CTL=$!
	./poc1 victim /etc/pam.d/$TST &
	V_TST=$!
	sleep 1
fi

$F/usr/bin/falco -c $F/etc/falco/falco.yaml -r $F/etc/falco/falco_rules.yaml "${EXTRA[@]}" \
	-o engine.kind=modern_ebpf \
	-o "load_plugins[0]=container" -o "plugins[0].library_path=$F/usr/share/falco/plugins/libcontainer.so" \
	-o webserver.enabled=false >$LOG 2>&1 &
FALCO=$!
for _ in $(seq 60); do
	grep -q "Opening 'syscall' source" $LOG && break
	sleep 1
done
sleep 6
if ! kill -0 $FALCO 2>/dev/null; then
	echo "Falco did not start:"
	tail -5 $LOG
	exit 1
fi

case $CASE in
seccomp-chdir)
	$AS ./poc1 control $CTL
	sleep 1
	$AS ./poc1 chdir $TST
	;;
seccomp-clone)
	kill -USR1 $V_CTL # control: a target nobody interfered with
	sleep 1
	$AS ./poc1 forge $V_TST $COMM # unprivileged: forged clone() "returning" the pid of root's process
	sleep 1
	kill -USR1 $V_TST
	wait $V_CTL $V_TST
	;;
int80)
	$AS ./poc2 native /etc/pam.d/$CTL
	sleep 1
	$AS ./poc2 int80 /etc/pam.d/$TST /tmp/harmless.txt
	;;
ia32-322)
	$AS ./poc3 /etc/pam.d/$CTL /etc/pam.d/$TST $COMM
	;;
*)
	echo "unknown case"
	;;
esac

sleep 3
kill -0 $FALCO 2>/dev/null || echo "!!! Falco was not running at the end of the case; the result is not valid"
kill $FALCO
wait $FALCO 2>/dev/null

ALERT='Sensitive file opened for reading by non-trusted program'
echo "--- Falco: alerts of the stock rule \"Read sensitive file untrusted\""
grep -a "$ALERT" $LOG |
	sed -E 's/^([^ ]+) .*(file=[^ ]+) .*(user=[^ ]+ user_uid=[^ ]+) .*(process=[^ ]+) .*(command=.*) terminal=.*/\1 \2 \3 \4 \5/'
if [ "$MODE" = diag ]; then
	echo "--- Falco: diagnostic rules"
	grep -a -o 'POC \(open\|event\) .*' $LOG | sed -E 's/ container_id=.*//'
fi
grep -a -m1 'event drop detected' $LOG
C=$(grep -a "$ALERT" $LOG | grep -c "file=/etc/pam.d/$CTL ")
T=$(grep -a "$ALERT" $LOG | grep -c "file=/etc/pam.d/$TST ")
echo "--- verdict"
echo "stock alerts for the control read: $C   for the test read: $T"
if [ "$C" -ge 1 ] && [ "$T" -eq 0 ]; then
	echo "REPRODUCED: both files were read (see the KERNEL lines); only the control read was reported"
elif [ "$C" -eq 0 ]; then
	echo "INVALID RUN: the control read was not reported; check $LOG"
else
	echo "NOT REPRODUCED: the test read was reported"
fi
