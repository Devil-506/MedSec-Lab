from concurrent.futures import ThreadPoolExecutor
from main import Receiver,sign
import secrets

def evaluate():
    key=secrets.token_bytes(32)
    r=Receiver({'demo':key},window=10,max_entries=2,max_message_bytes=256)
    a=sign('demo',{'v':1},key,100)
    with ThreadPoolExecutor(max_workers=8) as pool:
        accepted=sum(pool.map(lambda _:r.verify(a,100),range(32)))
    b=sign('demo',{'v':2},key,100)
    c=sign('demo',{'v':3},key,100)
    cases={'concurrent_duplicate_accepted_once':accepted==1,'second_distinct_accepted':r.verify(b,100),'capacity_fails_closed':not r.verify(c,100),'expired_message_rejected':not r.verify(c,111),'new_message_after_expiry':r.verify(sign('demo',{},key,111),111),'oversized_message_rejected':not r.verify(sign('demo',{'data':'a'*300},key,111),111),'invalid_nonce_rejected':not r.verify(sign('demo',{},key,111,nonce='z'*32),111)}
    return {'parallel_attempts':32,'accepted_duplicates_including_original':accepted,'checks':cases,'all_passed':all(cases.values()),'warning':'Process-local security demonstration only; restart, clock rollback, transport security and distributed replay state are out of scope.'}

if __name__=='__main__':
    import json
    print(json.dumps(evaluate(),indent=2,allow_nan=False))
