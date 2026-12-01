import json, os, queue, subprocess, sys, tempfile, threading, time, unittest, uuid, signal
from pathlib import Path
RELAY = Path(__file__).with_name('nexus_relay.py')
MOCK = '''#!/usr/bin/env python3
import json, sys, threading, time
lock=threading.Lock()
def send(o):
    with lock:
        print(json.dumps(o), flush=True)
def work():
    send({"method":"turn/started","params":{"threadId":"t"}})
    time.sleep(0.7)
    send({"method":"item/agentMessage/delta","params":{"threadId":"t","delta":"done"}})
    send({"method":"turn/completed","params":{"threadId":"t"}})
for line in sys.stdin:
    req=json.loads(line)
    if req.get("method")=="turn/start":
        send({"id":req["id"],"result":{}})
        threading.Thread(target=work,daemon=True).start()
    elif "id" in req:
        send({"id":req["id"],"result":{"pid":__import__("os").getpid()}})
'''
class Client:
    def __init__(self, env, sid, after=0, epoch='-'):
        self.p=subprocess.Popen([sys.executable,'-u',str(RELAY),'attach',sid,str(after),epoch],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.q=queue.Queue()
        def read():
            for line in self.p.stdout:
                self.q.put(json.loads(line))
            self.q.put(None)
        threading.Thread(target=read,daemon=True).start()
    def get(self):
        x=self.q.get(timeout=8)
        if x is None: raise RuntimeError('relay exited: '+self.p.stderr.read().decode())
        return x
    def send(self,n,msg):
        self.p.stdin.write((json.dumps({'nexus':'write','write':n,'message':msg})+'\n').encode()); self.p.stdin.flush()
    def close(self):
        self.p.stdin.close()
        try: self.p.wait(timeout=5)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()
        self.p.stdout.close(); self.p.stderr.close()
class RelayTest(unittest.TestCase):
    def test_disconnect_resume_dedup(self):
        with tempfile.TemporaryDirectory(prefix='nr-', dir='/tmp') as home:
            env=dict(os.environ,HOME=home,PATH=home+':'+os.environ['PATH'])
            mock=Path(home)/'codex'; mock.write_text(MOCK); mock.chmod(0o700)
            sid=uuid.uuid4().hex; a=None;b=None;pid=None
            try:
                a=Client(env,sid); hello=a.get(); self.assertEqual(hello['nexus'],'attached'); self.assertTrue(hello['reset']); epoch=hello['epoch']; self.assertEqual(a.get()['nexus'],'ready')
                a.send(1,{'id':1,'method':'initialize'})
                seen=[a.get(),a.get()]; pid=next(x['message']['result']['pid'] for x in seen if x['nexus']=='event'); seq=max(x['seq'] for x in seen)
                a.send(2,{'id':2,'method':'turn/start'})
                while True:
                    x=a.get(); seq=x['seq']
                    if x.get('message',{}).get('method')=='turn/started': break
                a.p.kill(); a.close(); a=None; time.sleep(1)
                b=Client(env,sid,seq,epoch); h=b.get(); self.assertFalse(h['reset']); self.assertEqual(h['received'],2)
                replay=[]
                while True:
                    x=b.get()
                    if x['nexus']=='ready': break
                    replay.append(x)
                self.assertEqual([x.get('message',{}).get('method') for x in replay].count('turn/completed'),1)
                self.assertTrue(any(x.get('message',{}).get('params',{}).get('delta')=='done' for x in replay))
                b.send(2,{'id':2,'method':'turn/start'}) # same write must not run twice
                b.send(3,{'id':3,'method':'model/list'})
                got=[]
                while len(got)<2: got.append(b.get())
                self.assertEqual(next(x['message']['result']['pid'] for x in got if x['nexus']=='event'),pid)
                self.assertFalse(any(x.get('message',{}).get('method')=='turn/started' for x in got))
                self.assertEqual(next(x['write'] for x in got if x['nexus']=='ack'),3)
            finally:
                if a:a.close()
                if b:b.close()
                if pid:
                    try:os.kill(pid,signal.SIGTERM)
                    except ProcessLookupError:pass
                time.sleep(1.2)
if __name__=='__main__': unittest.main()
