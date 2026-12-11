import hashlib,hmac,json,secrets,time,threading

def canonical(data):return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sign(device,payload,key,now=None,nonce=None):
    msg={'device':device,'timestamp':int(time.time() if now is None else now),'nonce':nonce or secrets.token_hex(16),'payload':payload};return {**msg,'signature':hmac.new(key,canonical(msg),hashlib.sha256).hexdigest()}
class Receiver:
    def __init__(self,keys,window=60):self.keys=dict(keys);self.window=window;self.seen={};self.lock=threading.Lock()
    def verify(self,message,now=None):
        now=int(time.time() if now is None else now)
        try:
            if set(message)!= {'device','timestamp','nonce','payload','signature'}:return False
            device=message['device'];ts=message['timestamp'];nonce=message['nonce'];sig=message['signature'];key=self.keys[device]
            if type(ts)!=int or abs(now-ts)>self.window or not isinstance(nonce,str) or len(nonce)!=32 or not isinstance(sig,str):return False
            body={k:v for k,v in message.items() if k!='signature'}
            if not hmac.compare_digest(sig,hmac.new(key,canonical(body),hashlib.sha256).hexdigest()):return False
            with self.lock:
                self.seen={k:v for k,v in self.seen.items() if v>=now};ident=(device,nonce)
                if ident in self.seen:return False
                self.seen[ident]=ts+self.window
            return True
        except (KeyError,TypeError,ValueError,AttributeError):return False
if __name__=='__main__':
    key=secrets.token_bytes(32);receiver=Receiver({'demo-device':key});msg=sign('demo-device',{'temperature':36.7},key);print('Valid:',receiver.verify(msg));print('Replay:',receiver.verify(msg));print('Tampered:',receiver.verify({**msg,'payload':{'temperature':99}}))
