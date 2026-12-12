# Video script (under 3 minutes, terminal only)

*Demonstration only. Not for use in a real substation or any safety-related system.*

Rules for the recording: terminal only. No desktop, taskbar, browser, Wireshark window or
logos. No clock on screen (turn off the tmux status bar clock), and no time figures in the
voiceover; the pace on screen is set by `DEMO_PAUSE`, not by the system. Say "QNX" and
"IEC 61850" as names only.

## Before recording

Build once so the demo only boots and runs:

```bash
cd ~/qnx-iec61850
scripts/test-all.sh 2                       # host and QNX builds (if not done yet)
scripts/build-image.sh dev
scripts/build-image.sh prod-a               # for the self-start segment
```

Terminal: 160 x 45 characters or larger, a plain dark theme, a large monospace font (so the
text is readable at 1080p).

tmux layout (one window, three panes), with the status bar off:

```bash
tmux new-session -d -s demo -x 160 -y 45
tmux set -t demo status off
tmux split-window -h -t demo -p 40
tmux split-window -v -t demo:0.1 -p 50
tmux send-keys -t demo:0.1 'tail -F ~/qnx-work/demo/breaker.log | grep --line-buffered -E "OPEN|CLOSED|ALARM|refused|replay|restart"' C-m
tmux send-keys -t demo:0.2 'tail -F ~/qnx-work/demo/guards.log' C-m
tmux attach -t demo
```

- Left pane (60 %): the demo, one line per step.
- Top right: the breaker's own log (opens, closes, alarms, refused frames).
- Bottom right: the guards' log (start-up and dropped frames on guest B).

Check before the real take: run the demo once and confirm that the two right panes show
useful lines (the log file names come from `scripts/demo.sh`; adjust the grep if needed).

Record the demo in one take, then cut. The guests take a while to boot; cut that wait out.

```bash
GOOSE_AUTH=1 DEMO_PAUSE=4 scripts/demo.sh   # in the left pane
```

## Shot list and voiceover

Times are positions in the finished video, not measurements.

### 0:00 to 0:10, the trip (cold open)

Screen: the left pane as steps 5, 6 and 7 appear: fault injected, relay tripped, breaker
opened. The top right pane shows the breaker's OPEN line.

Voiceover:
> A fault current goes into a protection relay running on QNX. It trips, sends an IEC 61850
> GOOSE message, and the breaker on a second QNX machine opens.

### 0:10 to 0:50, slot for the animated explainer

Leave 30 to 40 seconds for the animation you add (two guests, goose_guard owning `/dev/bpf`,
the relay and breaker talking through `/dev/goose`, slm and server-monitor keeping it
running). Suggested voiceover over the animation:
> This is libiec61850, the open-source IEC 61850 library, ported to QNX 8.0. Two QNX guests
> run in QEMU. The relay and the breaker never touch the network card. One small QNX resource
> manager, goose_guard, is the only program the security policy lets open raw Ethernet. It
> sends only GOOSE, drops replays and broken frames, and signs every frame. slm starts
> everything and restarts what dies.

### 0:50 to 1:10, a replayed trip is refused

Screen: step 8 (close refused, operator closes the breaker), then step 9 (replayed old trip
dropped by the guard on B). Bottom right: the guard's "dropped GOOSE ... replay or old frame"
line.

Voiceover:
> The fault is cleared and the operator closes the breaker. Now an attacker sends the old trip
> frame again. Before this work, the library accepted it and the breaker opened. Now the guard
> sees that the message does not move forward and drops it. The breaker stays closed.

### 1:10 to 1:30, a forged trip is refused

Screen: step 10 (forged trip with stNum 100000, not signed, dropped; relay not locked out).

Voiceover:
> Next, a forged trip with much higher counters, so it looks newer than anything the relay
> sent. Every real frame carries an HMAC signature with a shared key. This one has none, so
> the guard drops it, and the real relay keeps working. This follows the idea of IEC 62351-6;
> it does not comply with it, and anyone holding the key could still forge a frame.

### 1:30 to 1:55, a frozen guard is recovered

Screen: steps 11 to 13 can pass quickly (relay paused, alarm, resumed, relay killed and
restarted); slow down on step 16 (guard on A hung, server-monitor killed it, slm restarted
it, the relay reconnected) and step 17 (a second fault still opens the breaker).

Voiceover:
> If the relay stops, the breaker raises an alarm. If it is killed, slm starts it again. And
> if the guard itself hangs, QNX server-monitor notices that it no longer answers, kills it,
> slm starts a new one, and the relay reconnects. A second fault still opens the breaker.

### 1:55 to 2:30, it starts itself

Screen: in the left pane, boot the production image of guest A and show its console. This
image has no ssh and no login shell.

```bash
( unset SSH_PORT MMS_PORT STATE_DIR VM_DIR
  IMAGE=prod GUEST=a GOOSE_NET="mcast=230.0.0.1:12345,localaddr=127.0.0.1" \
    GOOSE_MAC=52:54:00:61:85:0a scripts/start-qemu.sh )
grep -A 22 'starting slm' ~/qnx-work/vm-prod-a/output/console.log
```

Expected lines (from `evidence/prod-console-a.txt`): slm started, then server-monitor (uid
1104), goose_guard (uid 1101) and relay (uid 1102), each with its own type; the boot-time
check refusing `/dev/bpf` to root of type `intruder_t` and to the relay's uid; and the guard's
"authentication on" line.

Voiceover:
> This is the production image. No ssh, no login. At boot, slm starts server-monitor, the
> guard and the relay, each under its own user and security type, and a boot-time check shows
> that even root cannot open raw Ethernet.

Afterwards: `( unset SSH_PORT MMS_PORT STATE_DIR VM_DIR; IMAGE=prod GUEST=a scripts/stop-qemu.sh )`.

### 2:30 to 2:50, close

Screen: the last demo line, "Done: 17 of 17 steps ok", then the repository URL typed as text
in the terminal:

```bash
echo "github.com/ayaanabbasraza5/qnx-iec61850"
```

Voiceover:
> Every step you saw is in the repository with its evidence file, and the captures decode on
> any machine with tshark. The library fixes will be offered to its maintainers. This is a
> demonstration, not for use in a real substation.

## Length check

Seven segments, about 2 minutes 50 seconds with the explainer slot at 40 seconds. If it runs
long, shorten the 1:30 segment first.
