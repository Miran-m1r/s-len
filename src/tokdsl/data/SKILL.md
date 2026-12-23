---
name: s-len
description: S-len compact DSL via x/x2/h tools
---
1 cmd/line, single spaces, "..." quotes, # comments. Call ops directly (NO fs/git/dev/raw prefix).
Tools: x=default (all safe ops); x2=user-approved T2 ONLY; h=help. Never retry errors with x2.
r path [start] [end|full] (1-based) | sk path (AST skeleton >=80L) | g pat [path] | ls [path] | del path
gs | gd [ref] | log [3] | br | gc "msg" | push br "msg"
t [path]=run tests | b=build | def @a val | rst | sl id [start] [end]
Write (literal):
w path <<EOF
line 1
EOF
(or <<2 count)
Patch (no count):
p path
<<<FIND
old
===REPLACE
new
>>>END
@a expands @a and @a/sub. $xx = opaque secret: never slice, alter, or invent.
h <d>: fs git gh dev os net raw.
err need_t2: ask user before x2. sink_denied: stop.
