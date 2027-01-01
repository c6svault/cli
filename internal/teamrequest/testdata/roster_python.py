"""Independent RFC0017 review encoder. No JavaScript codec imports."""
import copy, hashlib, json, pathlib, struct, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
MAX=(1<<63)-1
N=int('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',16)
def u16(n):
    assert isinstance(n,int) and 0<=n<=65535
    return struct.pack('>H',n)
def uint(s):
    assert isinstance(s,str) and s.isascii() and s.isdigit() and not s.startswith('0')
    n=int(s); assert 1<=n<=MAX
    return struct.pack('>Q',n)
def id_(s):
    assert isinstance(s,str)
    b=s.encode('utf-8'); assert 1<=len(b)<=128 and b'\x00' not in b
    return u16(len(b))+b
def hexb(s,n):
    assert isinstance(s,str) and len(s)==n*2 and s.lower()==s
    b=bytes.fromhex(s); assert b.hex()==s
    return b
def digest(s):
    b=hexb(s,32); assert b!=bytes(32)
    return b
def point(s):
    b=hexb(s,65); assert b[0]==4
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),b)
    return b
def domain(s): return ('c6s.manager-roster.'+s+'.v1\x00').encode()
def verify(transcript,sig_hex,key_hex):
    s=hexb(sig_hex,64); r,v=int.from_bytes(s[:32],'big'),int.from_bytes(s[32:],'big')
    assert 0<r<N and 0<v<N
    key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),point(key_hex))
    key.verify(encode_dss_signature(r,v),transcript,ec.ECDSA(hashes.SHA256()))
def identity(a):
    return b''.join(id_(a[k]) for k in ['userId','personalOrganizationId','personalVaultId','recipientKeyId'])+uint(a['recipientKeyGeneration'])+point(a['recipientEncryptionPublicKey'])
def account(a): return identity(a['identity'])+uint(a['securityGeneration'])+digest(a['q1Digest'])+digest(a['bundleDigest'])
def access(a):
    assert a['role'] in (1,2,3)
    return id_(a['membershipId'])+uint(a['membershipGeneration'])+id_(a['accessId'])+uint(a['accessGeneration'])+bytes([a['role']])
def device(a): return id_(a['deviceId'])+id_(a['admissionId'])+uint(a['admissionGeneration'])+point(a['signingPublicKey'])

def origin(s):
    import re
    assert isinstance(s,str) and 1<=len(s)<=256 and all(0x21<=ord(c)<=0x7e for c in s)
    m=re.fullmatch(r'https://([^/:?#]+)(?::([1-9][0-9]{0,4}))?(/?)',s); assert m
    host=m[1]; assert len(host)<=253
    for label in host.split('.'):
        assert 1<=len(label)<=63 and re.fullmatch('[a-z0-9](?:[a-z0-9-]*[a-z0-9])?',label) and not label.startswith('xn--')
    if re.fullmatch('[0-9.]+',host):
        parts=host.split('.'); assert len(parts)==4
        assert all(re.fullmatch('(0|[1-9][0-9]{0,2})',x) and int(x)<=255 for x in parts)
    else:
        last=host.split('.')[-1]; assert re.search('[a-z]',last) and not re.fullmatch('0x[0-9a-f]*',last)
    if m[2]: assert int(m[2])<=65535
    b=s.encode('ascii'); return u16(len(b))+b

def admitted(a):
    assert a['antecedentKind'] in (1,2)
    return device(a)+bytes([a['antecedentKind']])+digest(a['antecedentDigest'])
def signer(a): return admitted(a)+id_(a['rosterPermissionId'])+uint(a['rosterPermissionGeneration'])
def receiver(a): return account(a['account'])+access(a['access'])+admitted(a['device'])
def actor(a):
    assert a['access']['role']==3
    return account(a['account'])+access(a['access'])+signer(a['device'])
def manager(a):
    assert a['access']['role']==3 and 0<=len(a['signers'])<=16
    return account(a['account'])+access(a['access'])+u16(len(a['signers']))+b''.join(signer(x) for x in a['signers'])
def scope(a): return origin(a['origin'])+id_(a['teamOrganizationId'])+id_(a['teamVaultId'])
def ref(a): return uint(a['sequence'])+uint(a['rosterGeneration'])+digest(a['headDigest'])
def prefix(s): return domain(s)+bytes([1,1,1])
def head(a):
    assert 1<=len(a['managers'])<=128
    b=prefix('head')+scope(a)+uint(a['sequence'])+hexb(a['predecessorDigest'],32)+uint(a['rosterGeneration'])+id_(a['operationId'])+digest(a['preAuthorityDigest'])+digest(a['introductionEvidenceDigest'])+actor(a['author'])+u16(len(a['managers']))+b''.join(manager(x) for x in a['managers'])
    assert len(b)<=262144
    return b
def companion(a):
    assert a['kind'] in (1,2) and a['consent']==1
    b=prefix('companion')+scope(a)+bytes([a['kind']])+id_(a['operationId'])+id_(a['challengeId'])+digest(a['challenge'])+digest(a['operationEvidenceDigest'])+digest(a['channelBindingDigest'])+receiver(a['receiver'])+actor(a['grantor'])+ref(a['head'])+bytes([1])
    assert len(b)<=8192
    return b
def receipt(a):
    assert a['kind'] in (1,2)
    b=prefix('receipt')+scope(a)+bytes([a['kind']])+id_(a['operationId'])+digest(a['recordCommitment'])+ref(a['head'])+id_(a['receiptId'])+digest(a['operationEvidenceDigest'])+digest(a['committedAuthorityDigest'])
    assert len(b)<=2048
    return b
def commitment(kind,b): return hashlib.sha256(domain(kind+'-commitment')+b).hexdigest()

def independent_signature(transcript, scalar_hex, nonce_hex):
    d=int(scalar_hex,16); k=int(nonce_hex,16); assert 0<d<N and 0<k<N
    r=ec.derive_private_key(k,ec.SECP256R1()).public_key().public_numbers().x%N
    s=(pow(k,-1,N)*(int.from_bytes(hashlib.sha256(transcript).digest(),'big')+r*d))%N
    assert r and s
    return (r.to_bytes(32,'big')+s.to_bytes(32,'big')).hex()
