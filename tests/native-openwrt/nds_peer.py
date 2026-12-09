"""Synthetic Unix socket peers in private fixture directory; no real daemon or router."""
import fcntl
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
assert os.geteuid()==0
exe=os.path.abspath(sys.argv[1])
mac='02:00:00:00:00:01'
with tempfile.TemporaryDirectory(prefix='nf-nds-peer-') as tmp:
    os.chdir(tmp)
    listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    listener.bind('ndsctl.sock')
    os.chmod('ndsctl.sock',0o600)
    listener.listen(5)
    listener.settimeout(2)
    errors=[]
    def case(op,want,response,expected,*,pid=None,cap=64,arg=None,delay=0):
        def server():
            try:
                conn,_=listener.accept()
                with conn:
                    conn.settimeout(1.5)
                    data=b''
                    while b'\r\n\r\n' not in data:
                        chunk=conn.recv(128)
                        if not chunk:break
                        data+=chunk
                    assert data==expected,(data,expected)
                    if delay:time.sleep(delay)
                    if response:
                        try:conn.sendall(response)
                        except BrokenPipeError:
                            if not delay:raise
            except Exception as e:errors.append(repr(e))
        thread=threading.Thread(target=server)
        thread.start()
        subprocess.run([exe,str(os.getpid() if pid is None else pid),str(op),str(want),str(cap),arg or '-'],check=True,timeout=4)
        thread.join(3)
        assert not thread.is_alive() and not errors,errors
    case(0,1,b'{}',b'json\r\n\r\n')
    case(1,1,b'Yes',f'auth {mac}\r\n\r\n'.encode(),arg=mac)
    case(2,1,b'Yes',f'deauth {mac}\r\n\r\n'.encode(),arg=mac)
    case(1,0,b'No',f'auth {mac}\r\n\r\n'.encode(),arg=mac)
    case(2,0,b'Yes\0',f'deauth {mac}\r\n\r\n'.encode(),arg=mac)
    case(0,0,b'1234567',b'json\r\n\r\n',cap=8)
    case(0,0,b'{}',b'json\r\n\r\n',delay=1.2)
    case(1,0,b'',b'',pid=os.getpid()+100000,arg=mac)
    def no_connection(op=0,arg='-'):
        subprocess.run([exe,str(os.getpid()),str(op),'0','64',arg],check=True,timeout=3)
        listener.settimeout(.15)
        try:
            conn,_=listener.accept()
            conn.close()
            raise AssertionError('unexpected connection')
        except TimeoutError:pass
        finally:listener.settimeout(2)
    with open('ndsctl.lock','r+') as lock:
        fcntl.lockf(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        no_connection()
    no_connection(1,'02:00:00:00:00:zz')
    no_connection(3)
    os.chmod('ndsctl.sock',0o666)
    no_connection()
    os.chmod('ndsctl.sock',0o600)
    os.unlink('ndsctl.lock')
    Path('ndsctl.lock').symlink_to('missing')
    no_connection()
    os.unlink('ndsctl.lock')
    listener.close()
    os.chdir('/')
print('PASS: actual AF_UNIX peer credentials, fixed frame, exact reply, record lock, unsafe paths, saturation and deadline')
