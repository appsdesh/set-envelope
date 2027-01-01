"""Exercise the draft examples using an ephemeral ES256 key."""
import base64, json, re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

def encode(obj):
    return base64.urlsafe_b64encode(obj).rstrip(b'=')

def segment(obj):
    return encode(json.dumps(obj,separators=(',',':')).encode())

source=next(Path('.').glob('draft*.md')).read_text()
examples=[json.loads(block.split('\n\n')[-1]) for block in
          re.findall(r'~~~(?:json|http)\n(.*?)\n~~~',source,re.S)]
header,original=examples[:2]
def envelope_type(protected):
    return protected.get("typ") == "set-envelope+jwt"
assert envelope_type(header)
assert not envelope_type({})
for other in ("JWT","secevent+jwt","application/set-envelope+jwt","secevent-batch+jwt"):
    assert not envelope_type(dict(header,typ=other))
print("Protected header type checks passed.")
key=ec.generate_private_key(ec.SECP256R1())
algorithm=ec.ECDSA(hashes.SHA256())
def sign(body):
    message=segment(header)+b'.'+segment(body)
    r,s=utils.decode_dss_signature(key.sign(message,algorithm))
    sig=r.to_bytes(32,'big')+s.to_bytes(32,'big')
    token=message+b'.'+encode(sig)
    data,encoded=token.rsplit(b'.',1)
    raw=base64.urlsafe_b64decode(encoded+b'==')
    der=utils.encode_dss_signature(int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big'))
    key.public_key().verify(der,data,algorithm)
    return token.decode()

def valid(body):
    rows=body.get('records')
    if not isinstance(rows,list) or not rows:
        return False
    count=body.get('count',len(rows))
    return type(count) is int and count==len(rows)
assert valid(original)
assert valid({k:v for k,v in original.items() if k!='count'})
for bad in (0,-1,1,3,'2',True,None,2.5):
    assert not valid(dict(original,count=bad))
assert not valid(dict(original,records=[],count=0))
print('Count checks passed.')
first=sign(original)
original=original.copy()
original.pop('count')
shared,original=original,original.pop('records')
assert set(shared)=={"iss","aud","iat"}
assert all(set(r)=={'sub_id','jti','events'} for r in original)

base="https://schemas.openid.net/secevent/caep/event-type/"
a,b=original
assert a["sub_id"]["format"]=="opaque"
assert b["sub_id"]["format"]=="jwt_id" and b["sub_id"]["iss"]
assert b["sub_id"]["jti"]!=b["jti"]
assert a["events"][base+"session-revoked"]["event_timestamp"] < shared["iat"]
change=b["events"][base+"token-claims-change"]
assert change["claims"]=={"role":"viewer"} and change["event_timestamp"] < shared["iat"]
print("CAEP example fields checked.")
ack=next(obj['ack'] for obj in examples if isinstance(obj,dict) and obj.get('maxEvents')==0)
pending=[r for r in original if r['jti'] not in ack]
assert [r['jti'] for r in pending]==['e-2']
retry=pending
later=dict(shared,iat=shared["iat"]+60)
body=dict(later,records=retry,count=len(retry))
assert valid(body) and not valid(dict(body,count=2))
second=sign(body)
assert first!=second
print(len(examples),'JSON bodies parsed. Two signatures verified. Retry contains e-2 only.')

seen=set()
def accept(rows, context=shared):
    ids=[r['jti'] for r in rows]
    if len(ids)!=len(set(ids)):
        raise ValueError('duplicate record ID')
    new=[]
    for r in rows:
        key=(context['iss'],'configured-stream',r['jti'])
        if key not in seen:
            seen.add(key)
            new.append(r['jti'])
    return new
assert accept(original[:1])==['e-1']
assert accept(original[::-1])==['e-2']
assert accept(retry,later)==[]
try:
    accept(original*2)
except ValueError:
    pass
else:
    raise AssertionError('accepted repeated ID')
print('Regrouping, replay and duplicate ID checks passed.')
