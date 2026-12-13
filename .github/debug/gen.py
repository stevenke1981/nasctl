# Temporary: renders the root task script for a CI experiment.
import sys, hashlib, os
sys.stdout.reconfigure(newline="\n")
src = open(os.environ['SRC'], encoding='utf-8').read()
body = src.split('const BODY: &str = r#"', 1)[1].split('"#;', 1)[0]
shell, stage, script, secs, trace, mode = sys.argv[1:7]
q = lambda t: "'" + t.replace("'", "'\\''") + "'"
body = body.replace('/bin/sh', shell)
body = body.replace('exec >/dev/null 2>&1 </dev/null', 'exec >/dev/null 2>%s </dev/null\nset -x' % q(trace), 1)
if mode == 'nosetsid':
    body = body.replace('command -v setsid', 'command -v nosuchsetsid', 1)
body = body.replace('keep=', 'keep_unused=')
hdr = "stage=%s\nup='up.sh'\nrd='res'\nwho=%s\nsum=%s\nsize=%d\nmark='genuine'\nsecs=%s\nmax=%d\nkeep=4\n" % (
    q(stage), q(os.environ['WHO']), hashlib.sha256(script.encode()).hexdigest(), len(script.encode()), secs, 1024 * 1024 + 1)
sys.stdout.write(hdr + body)
