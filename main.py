import hashlib
import heapq
import hmac
import json
import secrets
import threading
import time

def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def sign(device,payload,key,now=None,nonce=None):
    msg={'device':device,'timestamp':int(time.time() if now is None else now),'nonce':nonce or secrets.token_hex(16),'payload':payload}
    return {**msg,'signature':hmac.new(key,canonical(msg),hashlib.sha256).hexdigest()}

class Receiver:
    """Bounded, process-local replay cache. Fails closed when capacity is reached."""
    def __init__(self,keys,window=60,max_entries=10000,max_message_bytes=65536):
        if window<1 or max_entries<1 or max_message_bytes<1:
            raise ValueError('Limits must be positive')
        self.keys=dict(keys)
        self.window=window
        self.max_entries=max_entries
        self.max_message_bytes=max_message_bytes
        self.seen={}
        self.expirations=[]
        self.lock=threading.Lock()
        self.latest_now=None

    def verify(self,message,now=None):
        try:
            now=int(time.time() if now is None else now)
            if not isinstance(message,dict) or set(message)!= {'device','timestamp','nonce','payload','signature'}:
                return False
            device=message['device'];ts=message['timestamp'];nonce=message['nonce'];sig=message['signature']
            if not isinstance(device,str) or type(ts)!=int or abs(now-ts)>self.window:
                return False
            if not isinstance(nonce,str) or len(nonce)!=32 or any(c not in '0123456789abcdef' for c in nonce):
                return False
            if not isinstance(sig,str) or len(sig)!=64 or any(c not in '0123456789abcdef' for c in sig):
                return False
            body={k:v for k,v in message.items() if k!='signature'}
            encoded=canonical(body)
            if len(encoded)>self.max_message_bytes:
                return False
            if not hmac.compare_digest(sig,hmac.new(self.keys[device],encoded,hashlib.sha256).hexdigest()):
                return False
            with self.lock:
                # A rollback could otherwise reopen an expired nonce's validity window.
                if self.latest_now is not None and now<self.latest_now:
                    return False
                self.latest_now=now
                while self.expirations and self.expirations[0][0]<now:
                    _,identity=heapq.heappop(self.expirations)
                    self.seen.pop(identity,None)
                identity=(device,nonce)
                if identity in self.seen or len(self.seen)>=self.max_entries:
                    return False
                expiry=ts+self.window
                self.seen[identity]=expiry
                heapq.heappush(self.expirations,(expiry,identity))
            return True
        except (KeyError,TypeError,ValueError,AttributeError,RecursionError,OverflowError):
            return False

if __name__=='__main__':
    key=secrets.token_bytes(32)
    receiver=Receiver({'demo-device':key})
    msg=sign('demo-device',{'temperature':36.7},key)
    print('Valid:',receiver.verify(msg))
    print('Replay:',receiver.verify(msg))
    print('Tampered:',receiver.verify({**msg,'payload':{'temperature':99}}))
