---
name: tokdsl
description: Compact DSL via x/x2/h tools
---
1 directive/line, single spaces, "..." quotes spaces, # comments.
Tools: x(s)=T0/T1, x2(s)=approved T2, h(topic?)=help.
Ops (h <domain> for full list):
fs: r path [s] [e], w path <<N, p path <<N, g pat [path], ls [path], del path [T2]
git: gs, gd [ref], log [n], br, gc msg, push br msg [T2]
dev: t [target], b
meta: def @a val, rst, sl id [s] [e]
<<N: next N raw lines literal (no parse/def expand).
p body (1 marker/line): <<<FIND, old, ===REPLACE, new, >>>END.
@a expands @a and @a/sub in args.
$xx aliases are opaque secrets: never slice, inspect, hash, alter, or invent.
Domains: fs git gh dev os net raw.
err need_t2: ask user before x2. sink_denied: stop. Fix bad_line:N/bad_op/bad_ref.
