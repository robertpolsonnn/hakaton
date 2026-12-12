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
