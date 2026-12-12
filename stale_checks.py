from unittest.mock import patch, Mock
import quest as q
report = {"top_secret":[{"id":1,"name":"A"},{"id":2,"name":"B"}],
          "vulnerable_objects":[{"id":1,"name":"A","issue":q.ISSUE}]}
model = Mock()
a, b, c = Mock(), Mock(), Mock()
for obj, key in [(a,1),(b,2),(c,3)]: obj.Id=key
for label, state in [
    ('new secret object', {1:(a,'AES-256',['g']),2:(b,'AES-256',['g']),3:(c,None,['g'])}),
    ('new missing status', {1:(a,'AES-256',['g']),2:(b,None,['g'])})
]:
    with patch.object(q,'inspect_model',return_value=({q.ENC:{'g':q.STRING}},state,len(state))):
        for allow in (True, False):
            try:
                q.repair(model,report,allow_changes=allow)
            except ValueError as exc:
                assert 'Отчёт устарел' in str(exc)
            else:
                raise AssertionError(label)
        print('PASS: stale report stopped before write:',label)
model.CreateOperation.assert_not_called()