from unittest.mock import Mock, patch
from pathlib import Path
from tempfile import TemporaryDirectory
import quest as q

def failure(fn, reason):
    try:
        fn()
    except Exception as error:
        assert reason in str(error), (reason, error)
        return
    raise AssertionError('Expected failure: '+reason)

model = Path("security_audit_model.rnp")
def open_fake(app, fail=False):
    app.Project.FilePath = str(model)
    app.OpenProject.return_value = 0
    with patch.object(q, "DispatchEx", return_value=app):
        with q.opened(model):
            if fail:
                raise ValueError("primary")

for mode in ("hasproject", "close", "quit", "both"):
    for primary in (True, False):
        app = Mock()
        app.HasProject.side_effect = [False, RuntimeError("cleanup") if mode == "hasproject" else True]
        if mode in ("close", "both"):
            app.CloseProject.side_effect = RuntimeError("cleanup")
        if mode in ("quit", "both"):
            app.Quit.side_effect = RuntimeError("cleanup")
        failure(lambda:open_fake(app,primary),"primary" if primary else "cleanup")
        app.Quit.assert_called_once_with()
busy = Mock()
busy.HasProject.return_value = True
failure(lambda:open_fake(busy), "занят")
busy.Quit.assert_not_called()
busy.CloseProject.assert_not_called()
busy.OpenProject.assert_not_called()
print("PASS: Quit on 8 cleanup error paths, primary errors preserved; busy instance left untouched")

initial = q.verified(Path("."))
next_report = {"top_secret": [], "vulnerable_objects": []}
old_data=q.canonical(initial)
replace=Path.replace
write=Path.write_bytes
for mode in ("staging", "replace", "new", "racing"):
    with TemporaryDirectory(dir=Path.cwd()) as temp:
        dest=Path(temp)
        target=dest / "report.json"
        if mode!="new":
            q.publish(dest,initial)
        def block_write(self,raw):
            if mode=="staging" and self.name=="report.sha256":
                raise OSError("blocked")
            return write(self,raw)
        def block_replace(self,path):
            if path.name=="report.sha256":
                if mode=="racing":
                    path.with_name("report.json").write_bytes(b"third-party")
                raise OSError("blocked")
            return replace(self,path)
        with patch.object(Path,"write_bytes",block_write), patch.object(Path,"replace",block_replace):
            failure(lambda:q.publish(dest,next_report),"blocked")
        if mode=="racing":
            assert target.read_bytes()==b"third-party"
            failure(lambda:q.verified(dest),q.ALERT)
        elif mode=="new":
            assert not list(dest.iterdir())
        else:
            assert q.verified(dest)==initial and target.read_bytes()==old_data
        print("PASS: report digest blocked:",mode)

with TemporaryDirectory(dir=Path.cwd()) as temp:
    dest=Path(temp)
    q.publish(dest,initial)
    target=dest / "report.json"
    for action in ("verify","fix"):
        with patch.object(q,"DispatchEx") as dispatch, patch.object(q.sys,"argv",["quest.py","--dir",str(dest),action]+([] if action=="verify" else [str(model),str(dest/"result.rnp")])):
            target.write_bytes(old_data+b" ")
            failure(q.main, q.ALERT)
            dispatch.assert_not_called()
    print("PASS: exact-hash refusal before any COM launch")

import subprocess, sys
from types import SimpleNamespace
model_path=Path('security_audit_model.rnp')
with TemporaryDirectory(dir=Path.cwd()) as temp:
    root=Path(temp)
    for path in ('report.json','report.sha256'):
        (root/path).write_bytes(Path(path).read_bytes())
    peek=root/'after'/'audit.log'
    result=subprocess.run([sys.executable, '-B','-X','utf8','quest.py','--dir',str(root),'--log',str(peek),'verify'],capture_output=True,encoding='utf-8')
    assert result.returncode==0 and 'SHA-256' in peek.read_text(encoding="utf-8")
    initial_bytes=model_path.read_bytes()
    result=subprocess.run([sys.executable,'-B','-X','utf8','quest.py','--log',str(model_path),'audit',str(model_path)],capture_output=True,encoding='utf-8')
    assert result.returncode==1 and 'совпадает' in result.stderr+result.stdout
    assert model_path.read_bytes()==initial_bytes
print('PASS: CLI creates log folder, prevents model/log collision')
sec,enc=q.SEC,q.ENC
class TestObject:
    Id=1
    Name='Wall'
    def __init__(self,a,b): self.data={1:'Top_Secret',2:a,3:b}
    def GetProperties(self):return self
    def ContainsS(self,guid): return guid in self.data
    def GetS(self,guid):
        text=self.data[guid]
        return SimpleNamespace(HasValue=lambda:text is not None,GetStringValue=lambda:text)

defs={sec:{1:q.STRING},enc:{2:q.STRING,3:q.STRING}}
project=Mock()
project.HasActiveOperation.return_value=False
project.Save.return_value=0
for a,b in [('None','   '),('NONE',''),('None','None'),('','')]:
    obj=TestObject(a,b)
    with patch.object(q,'objects',return_value=[obj]),patch.object(q,'properties',return_value=defs):
        report=q.scan(project)
        assert len(report['vulnerable_objects'])==1
        failure(lambda:q.repair(project,report),'Несколько одноимённых')
project.CreateOperation.assert_not_called()
assert q.value(TestObject('AES-128','AES-128'), defs, enc)=='AES-128'
for a,b in [('AES-128','AES-256'),('None','AES-256')]:
    failure(lambda:q.value(TestObject(a,b),defs,enc),'Противоречивые')
bad_type=TestObject(None,None)
del bad_type.data[3]
assert q.read_field(bad_type,{enc:{2:1,3:q.STRING}},enc)==(None,[3])
print('PASS: unassigned String remains available if assigned wrong type is empty')
print('PASS: same statuses/read consensus; no write on two eligible IDs; mixed values refused')
obj=TestObject('None',None)
op=project.CreateOperation.return_value
op.Rollback.side_effect=RuntimeError('secondary')
with patch.object(q,'objects',return_value=[obj]),patch.object(q,'properties',return_value=defs),patch.object(q,'write_status',side_effect=RuntimeError('primary')),patch.object(q.log,'warning') as warn:
    report=q.scan(project)
    failure(lambda:q.repair(project,report),'primary')
    warn.assert_called_once()
    assert 'откат' in str(warn.call_args)
op.Rollback.assert_called_once_with()
op.Apply.assert_not_called()
project.Save.assert_not_called()
print('PASS: simultaneous write and rollback failures: initial error preserved, warning logged, Save not called')
