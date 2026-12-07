#!/bin/bash
# Privileged, network-isolated acceptance on the host kernel. Only test files change.
set -euo pipefail
mode=${1:-inode}
[[ "$mode" == inode || "$mode" == fallback ]] || exit 2
root=$(cd "$(dirname "$0")/../.." && pwd)
fixture="$root/agent/tests/fixtures/native-linux"
dir=$(mktemp -d /tmp/trapd-native-honeytokens.XXXXXXXX)
container="trapd-native-$(basename "$dir")"
image=ubuntu:24.04
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  docker run --rm --network none -v "$dir:/test" "$image" sh -c 'rm -rf /test/*' >/dev/null 2>&1 || true
  rmdir "$dir" 2>/dev/null || true
}
trap cleanup EXIT
cp "$root/target/release/trapd-agent" "$dir/agent"
cp "$root/target/bpfel-unknown-none/release/trapd-agent-exec" "$dir/trapd-agent-exec"
cp "$fixture/actions.sh" "$dir/run.sh"
cc -O2 -o "$dir/probe" "$fixture/open_probe.c"
cc -O2 -o "$dir/failed-exec" "$fixture/failed_exec.c"
cc -O2 -pthread -o "$dir/thread-exec" "$fixture/thread_exec.c"
cp "$dir/probe" "$dir/decoy-exec"
python3 - "$dir" <<'PY'
import hashlib,json,os,sys
from pathlib import Path
p=Path(sys.argv[1]);(p/'state').mkdir();(p/'logs').mkdir()
(p/'decoy-invalid').write_bytes(b'not an executable format\n')
(p/'decoy.txt').write_bytes(b'fixture-decoy-only\n');os.chmod(p/'decoy.txt',0o600)
conf={key:False for key in ['prevention_enabled','memory_scan_enabled','fim_enabled','inventory_enabled','vuln_scan_enabled','cis_benchmark_enabled']}
conf.update(fs_watch_paths=[],honeytoken_detection_enabled=True)
# Model a previously accepted policy with its atomic anti-replay state.
(p/'state/config_issued_at.json').write_text(json.dumps({'issued_at':'2026-10-07T00:00:00Z','config':conf}))
tokens=[]
for prefix,name,mode in [('11111111','decoy.txt',384),('22222222','decoy-exec',448),('33333333','decoy-invalid',448)]:
 data=(p/name).read_bytes();os.chmod(p/name,mode)
 tokens.append(dict(id=prefix+'-0000-0000-0000-000000000111',path='/test/'+name,kind='password_note',mode=mode,size_bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),mimic_neighbor=False,deployed_at='2026-10-07T00:00:00Z',breadcrumbs=[]))
(p/'state/honeytokens.json').write_text(json.dumps({'tokens':tokens}))
(p/'no-btf').write_bytes(b'')
PY
mounts=()
if [[ "$mode" == fallback ]]; then mounts=(-v "$dir/no-btf:/sys/kernel/btf/vmlinux:ro"); fi
docker run --rm --name "$container" --privileged --pid host --network none -e MODE="$mode" \
  -v "$dir:/test" "${mounts[@]}" "$image" bash /test/run.sh > "$dir/actions.log" 2>&1 || {
  cat "$dir/actions.log"
  [[ ! -f "$dir/agent.log" ]] || tail -60 "$dir/agent.log"
  exit 1
}
# On failure: everything needed to tell a sensor that did not fire from one
# whose event was lost or folded later, without rerunning on that kernel.
diagnose() {
  echo "--- kernel $(uname -r)"
  local sudo=(); [[ $EUID -eq 0 ]] || sudo=(sudo -n)
  for tp in syscalls/sys_enter_statx syscalls/sys_enter_renameat2 syscalls/sys_enter_linkat \
    syscalls/sys_enter_execve syscalls/sys_enter_execveat sched/sched_process_exec; do
    "${sudo[@]}" cat "/sys/kernel/tracing/events/$tp/format" 2>/dev/null | grep -E "^name|field:" | grep -v common_ || echo "($tp format unreadable)"
  done
  echo "--- agent warnings/errors"
  grep -E "WARN|ERROR|SIGTERM|Shutdown|Consumer|honeytoken" "$dir/agent.log" | grep -v "/proc/net/" | sed 's/\x1b\[[0-9;]*m//g' | tail -40
  echo "--- actions"; tail -15 "$dir/actions.log"
  echo "--- agent eBPF programs (hook run_cnt recursion_misses)"
  python3 -c 'import re,sys
progs,hooks={},{}
for l in open(sys.argv[1]):
 f=dict(re.findall(r"(\w+): (\S+)",l))
 if "bpf-prog" in l:progs[f.get("prog_id")]=f
 elif "tp_name" in f or "func_name" in f:hooks[f.get("prog_id")]=f.get("tp_name") or f.get("func_name")
for pid,f in sorted(progs.items(),key=lambda x:int(x[0] or 0)):print(hooks.get(pid,"prog_id="+str(pid)),f.get("run_cnt"),f.get("recursion_misses"))' "$dir/bpf-progs.txt" 2>/dev/null
  echo "--- honeytoken hits (kind mode accessor pid exe path) and raw sensor events of the actors (class comm path)"
  python3 -c 'import json,sys
for l in open(sys.argv[1]):
 try:d=json.loads(l).get("unmapped",{}).get("trapd",{}).get("data",{})
 except ValueError:continue
 if not isinstance(d,dict):continue
 if "token_id" in d:a=d.get("accessor",{});print("hit",d.get("access_kind"),d.get("mode"),a.get("comm"),a.get("pid"),a.get("exe"),d.get("path"))
 elif d.get("comm") in ("probe","stat","ln","mv"):print("raw",json.loads(l).get("class_uid"),d.get("comm"),repr(d.get("path",d.get("old_path"))))' "$dir/events.ndjson"
}
python3 - "$dir" "$mode" <<'PY' || { diagnose; exit 1; }
import collections,json,sys
from pathlib import Path
p=Path(sys.argv[1]);mode=sys.argv[2];pid=int((p/'agent.pid').read_text());hits=[];file_events=collections.Counter();argv_cmds=[]
for line in (p/'events.ndjson').read_text().splitlines():
 try:e=json.loads(line)
 except ValueError:continue
 assert e.get('metadata',{}).get('version')=='1.9.0','local telemetry is not OCSF 1.9.0'
 source=e.get('unmapped',{}).get('trapd',{})
 d=source.get('data',{})
 if isinstance(d,dict) and source.get('origin',{}).get('source')=='ebpf_exec' and d.get('exe')=='/bin/true':
  argv_cmds.append(d.get('cmdline',''))
 if isinstance(d,dict) and e.get('class_uid')==1001 and d.get('comm') in ('probe','mv') and '/test/decoy.txt' in (d.get('path'),d.get('old_path')):
  file_events[d['comm']]+=1
 if isinstance(d,dict) and d.get('token_id','').startswith(('11111111-','22222222-','33333333-')):
  assert e.get('class_uid')==2004 and e.get('activity_id')==1,'incorrect finding class'
  assert e.get('finding_info',{}).get('uid')==e['metadata']['uid'],'finding identity changed'
  hits.append({'data':d})
assert hits,'no Honeytoken data'
# Short-lived processes keep their command line (issue #218).
probes=[f'/bin/true trapd-argv-probe {i} two words' for i in range(1,31)]
burst=[f'/bin/true trapd-argv-burst {i}' for i in range(1,101)]
# Every command line that arrived is complete: not empty, cut short or swapped.
# Exception: without BTF the capture at execve entry cannot fault in user
# pages, and on current kernels concurrent execs then lose their argv; the
# burst may arrive empty there, never cut or swapped (known limit, #260).
wrong=[c for c in argv_cmds if (c=='' and mode=='inode') or (c.startswith('/bin/true trapd-argv') and c not in probes+burst)]
assert not wrong,('argv wrong',wrong[:5],len(wrong),'events',len(argv_cmds),'probes ok',sum(c in argv_cmds for c in probes),'burst ok',sum(c in argv_cmds for c in burst))
# Sequential short-lived execs keep their command line in both modes.
missing=[c for c in probes if c not in argv_cmds]
assert not missing,('argv lost',missing[:5],len(missing),'events',len(argv_cmds))
# A concurrent burst may meet the pipeline's counted load shedding; an exec
# event missing without such a drop is lost.
lost=len(probes)+len(burst)-len(argv_cmds)
assert lost<=0 or 'userspace_channel_full' in (p/'agent.log').read_text(),('exec events lost without a counted drop',lost)
assert not any(e['data']['token_id'].startswith('33333333-') and e['data']['access_kind'] in ['exec','open'] for e in hits),'failed exec became content access'
assert not any(e['data'].get('accessor',{}).get('pid')==pid for e in hits),'agent self access leaked'
# File telemetry of the same actions (write opens, rename) must arrive too.
assert file_events['probe']>=3 and file_events['mv']>=1,('file telemetry',file_events)
counts=collections.Counter((e['data']['access_kind'],e['data'].get('mode')) for e in hits)
assert counts['open','alert'] >= (7 if mode=='inode' else 2),counts
assert counts['modify','alert']==3,counts
assert counts['rename','alert']==1,counts
assert counts['stat','signal']>=1 and counts['statx','signal']>=1,counts
assert not any(e['data'].get('open_flags',0)&0x10000 for e in hits),'failed O_DIRECTORY emitted'
if mode=='inode':
 assert counts['exec','alert']==3,counts
 assert counts['mmap','alert']==3,counts
else:assert counts['mmap','alert']==0,counts
log=(p/'agent.log').read_text()
assert 'Shutdown complete' in log,'agent did not shut down cleanly'
# With kernel BTF argv comes from the new process image; without it the
# execve-entry capture (with failed-exec cleanup) has to hold up on its own.
assert ('read from the new process image' in log)==(mode=='inode'),'exec argv source'
assert ('attached with verified kernel BTF' if mode=='inode' else 'kernel BTF layout unavailable') in log
print(mode, 'PASS', json.dumps({kind+'/'+grade:n for (kind,grade),n in sorted(counts.items())}))
PY
