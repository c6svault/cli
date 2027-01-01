"""Re-encode and verify PUBLIC synthetic Go H/C/R using independent Python code.

Not a runtime verifier or independent authority provider. Cryptography is only
required for this optional qualification helper, never by the CLI or Go tests.
"""
import json, sys
from roster_python import head, companion, receipt, domain, commitment, verify

f=json.load(open(sys.argv[1]))
hb=head(f['head']);cb=companion(f['companion']);rb=receipt(f['receipt'])
assert hb.hex()==f['headBytes'] and cb.hex()==f['companionBytes'] and rb.hex()==f['receiptBytes']
verify(domain('head-signature')+hb,f['headSignature'],f['head']['author']['device']['signingPublicKey'])
verify(domain('companion-grantor-signature')+cb,f['grantorSignature'],f['companion']['grantor']['device']['signingPublicKey'])
verify(domain('companion-receiver-signature')+cb,f['receiverSignature'],f['companion']['receiver']['device']['signingPublicKey'])
assert f['receipt']['recordCommitment']==commitment('companion',cb)
previous=hb
for frame in f['transitions']:
    hb=head(frame['head']);rb=receipt(frame['receipt'])
    assert hb.hex()==frame['bytes'] and rb.hex()==frame['receiptBytes']
    verify(domain('head-signature')+hb,frame['signature'],frame['head']['author']['device']['signingPublicKey'])
    assert frame['head']['predecessorDigest']==commitment('head',previous)
    assert frame['receipt']['recordCommitment']==commitment('head',hb)
    previous=hb
print('PASS: independent Python reproduces Go H/C/R, all signatures and',len(f['transitions']),'successors.')
