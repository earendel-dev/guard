//go:build linux && amd64

package process

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/earendel-dev/guard/core/integrity"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sandboxFixture verifies the actual OS environment rather than asserting helper availability.
func sandboxFixture(t *testing.T) (SandboxConfig, string) {
	t.Helper()
	b, e := integrity.Digest("/usr/bin/bwrap")
	if e != nil {
		if os.Getenv("GUARD_REQUIRE_SANDBOX") == "1" {
			t.Fatal(e)
		}
		t.Skip("bubblewrap not installed")
	}
	p, e := integrity.Digest("/usr/bin/prlimit")
	if e != nil {
		t.Fatal(e)
	}
	python, e := filepath.EvalSymlinks("/usr/bin/python3")
	if e != nil {
		t.Fatal(e)
	}
	return SandboxConfig{b, p}, python
}

// sandboxScript creates only synthetic scripts under a disposable test directory.
func sandboxScript(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "module.py")
	if e := os.WriteFile(path, []byte(text), 0600); e != nil {
		t.Fatal(e)
	}
	return path
}

// runSandboxProbe pins the reviewed fixture's exact bytes before entering its namespace.
func pythonPin(t *testing.T, path string) string {
	t.Helper()
	hash, err := integrity.Digest(path)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func runSandboxProbe(t *testing.T, config SandboxConfig, python, script string, limits PythonLimits) Result {
	t.Helper()
	hash, e := integrity.Digest(script)
	if e != nil {
		t.Fatal(e)
	}
	return RunPythonSandbox(context.Background(), config, python, pythonPin(t, python), script, hash, nil, limits)
}

// TestLinuxSandboxBoundary probes excluded files, writes, networking, spawning and limits.
func TestLinuxSandboxBoundary(t *testing.T) {
	config, python := sandboxFixture(t)
	secret := filepath.Join(t.TempDir(), "other-case.key")
	os.WriteFile(secret, []byte("synthetic-secret"), 0600)
	script := sandboxScript(t, fmt.Sprintf(`import json,os,socket,resource,errno,ctypes
checks={}
import sys,hashlib
checks['interpreter_digest']=hashlib.sha256(open(sys.executable,'rb').read()).hexdigest()==%q
checks['limiter_digest']=hashlib.sha256(open('/usr/bin/prlimit','rb').read()).hexdigest()==%q
for name,path in [('interpreter',sys.executable),('limiter','/usr/bin/prlimit')]:
 checks[name+'_mode']=(os.stat(path).st_mode & 0o777)==0o500
 try:
  open(path,'ab').write(b'changed');checks[name+'_readonly']=False
 except OSError:checks[name+'_readonly']=True
for name,path in [('unrelated_case',%q),('host_etc','/etc/passwd')]:
 try:
  open(path).read();checks[name]=False
 except OSError:checks[name]=True
try:
 open('/proc/1/root'+%q).read();checks['no_proc_root_escape']=False
except OSError:checks['no_proc_root_escape']=True
try:
 open('/work/module.py','a').write('changed');checks['readonly_module']=False
except OSError:checks['readonly_module']=True
checks['host_home']=not os.path.exists('/home')
checks['host_processes_hidden']=len([name for name in os.listdir('/proc') if name.isdecimal()])<=2
try:
 import sysconfig
 open(sysconfig.get_path('stdlib')+'/os.py','a').write('changed');checks['readonly_runtime']=False
except OSError:checks['readonly_runtime']=True
try:
 os.fork();checks['fork_denied']=False
except OSError:checks['fork_denied']=True
libc=ctypes.CDLL(None,use_errno=True)
checks['x32_denied']=libc.syscall(0x40000000|57)==-1 and ctypes.get_errno()==errno.EPERM
checks['clone3_denied']=libc.syscall(435,0,0)==-1 and ctypes.get_errno()==errno.EPERM
try:
 socket.create_connection(('1.1.1.1',443),timeout=.1);checks['network_denied']=False
except OSError:checks['network_denied']=True
checks['no_inherited_secret']='GUARD_SYNTHETIC_SECRET' not in os.environ
checks['address_space_limit']=resource.getrlimit(resource.RLIMIT_AS)==(134217728,134217728)
checks['cpu_limit']=resource.getrlimit(resource.RLIMIT_CPU)==(2,2)
checks['file_limit']=resource.getrlimit(resource.RLIMIT_FSIZE)==(8388608,8388608)
try:
 bytearray(200*1024*1024);checks['memory_enforced']=False
except MemoryError:checks['memory_enforced']=True
try:
 for i in range(8):
  with open('/tmp/chunk'+str(i),'wb') as f:f.write(b'x'*(2*1024*1024));f.flush()
 checks['scratch_enforced']=False
except OSError as error:checks['scratch_enforced']=error.errno==errno.ENOSPC
print(json.dumps(checks))
`, pythonPin(t, python), config.PrlimitSHA256, secret, secret))
	t.Setenv("GUARD_SYNTHETIC_SECRET", "never-inherit")
	result := runSandboxProbe(t, config, python, script, PythonLimits{128, 2, 65536, 10 * time.Second})
	if result.Err != nil {
		if os.Getenv("GUARD_REQUIRE_SANDBOX") == "1" {
			t.Fatalf("sandbox failed: %v\n%s", result.Err, result.Output)
		}
		t.Skipf("namespace profile refused; no fallback: %v: %s", result.Err, result.Output)
	}
	var checks map[string]bool
	if e := json.Unmarshal(result.Output, &checks); e != nil {
		t.Fatalf("invalid probe: %v: %s", e, result.Output)
	}
	if len(checks) != 23 {
		t.Fatal(checks)
	}
	for name, passed := range checks {
		if !passed {
			t.Error("isolation failed:", name)
		}
	}
	data, _ := os.ReadFile(secret)
	if string(data) != "synthetic-secret" {
		t.Fatal("unrelated evidence modified")
	}
}

// TestLinuxSandboxFaults enforces CPU, wall time and output limits in real namespaces.
func TestLinuxSandboxFaults(t *testing.T) {
	config, python := sandboxFixture(t)
	probe := runSandboxProbe(t, config, python, sandboxScript(t, "print('ready')"), PythonLimits{128, 1, 1024, 5 * time.Second})
	if probe.Err != nil {
		if os.Getenv("GUARD_REQUIRE_SANDBOX") == "1" {
			t.Fatalf("%v: %s", probe.Err, probe.Output)
		}
		t.Skip("namespace profile unavailable")
	}
	for _, test := range []struct {
		name, script string
		timeout      time.Duration
		truncated    bool
	}{{"cpu", "while True: pass", 5 * time.Second, false}, {"wall", "import time; time.sleep(20)", 200 * time.Millisecond, false}, {"output", "print('x'*100000)", 5 * time.Second, true}} {
		t.Run(test.name, func(t *testing.T) {
			r := runSandboxProbe(t, config, python, sandboxScript(t, test.script), PythonLimits{128, 1, 1024, test.timeout})
			if test.truncated {
				if !r.Truncated || len(r.Output) != 1024 {
					t.Fatalf("output bound failed: %v, %d", r.Err, len(r.Output))
				}
			} else if r.Err == nil {
				t.Fatal("runaway module accepted")
			}
		})
	}
	r := runSandboxProbe(t, SandboxConfig{strings.Repeat("0", 64), config.PrlimitSHA256}, python, sandboxScript(t, "print('unreachable')"), PythonLimits{128, 1, 1024, time.Second})
	if r.Err == nil {
		t.Fatal("modified sandbox helper accepted")
	}
}

// TestSandboxPrivateAncestor snapshots reviewed code before host DAC capabilities are dropped.
func TestSandboxPrivateAncestor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixture requires a root reader and a different directory owner")
	}
	config, python := sandboxFixture(t)
	parent := t.TempDir()
	script := filepath.Join(parent, "module.py")
	os.WriteFile(script, []byte("print('reviewed-snapshot')"), 0600)
	if e := os.Chown(parent, 65534, 65534); e != nil {
		t.Fatal(e)
	}
	r := runSandboxProbe(t, config, python, script, PythonLimits{128, 1, 1024, 5 * time.Second})
	if r.Err != nil || strings.TrimSpace(string(r.Output)) != "reviewed-snapshot" {
		t.Fatalf("private ancestor blocked reviewed snapshot: %v: %s", r.Err, r.Output)
	}
	hash, _ := integrity.Digest(script)
	os.WriteFile(script, []byte("print('changed')"), 0600)
	r = RunPythonSandbox(context.Background(), config, python, pythonPin(t, python), script, hash, nil, PythonLimits{128, 1, 1024, time.Second})
	if r.Err == nil {
		t.Fatal("changed code snapshot accepted")
	}
}
