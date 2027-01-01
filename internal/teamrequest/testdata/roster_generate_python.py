# PUBLIC SYNTHETIC non-production RFC0017 fixture reproduction.
# Independent Python review source; requires Python cryptography for P-256.
import json, hashlib
from roster_python import *
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
D=lambda s:hashlib.sha256(s.encode()).hexdigest()
K=lambda n:ec.derive_private_key(n,ec.SECP256R1()).public_key().public_bytes(Encoding.X962,PublicFormat.UncompressedPoint).hex()
S=lambda n:n.to_bytes(32,'big').hex()
def who(name,enc,sign,role=3):
 a={'identity':{'userId':name,'personalOrganizationId':'personal-org-'+name,'personalVaultId':'personal-vault-'+name,'recipientKeyId':'recipient-'+name,'recipientKeyGeneration':'1','recipientEncryptionPublicKey':K(enc)},'securityGeneration':'1','q1Digest':D('q1-'+name),'bundleDigest':D('bundle-'+name)}
 x={'membershipId':'member-'+name,'membershipGeneration':'1','accessId':'access-'+name,'accessGeneration':'1','role':role}
 s={'deviceId':'device-'+name,'admissionId':'admission-'+name,'admissionGeneration':'1','signingPublicKey':K(sign),'antecedentKind':1,'antecedentDigest':D('antecedent-'+name),'rosterPermissionId':'permission-'+name,'rosterPermissionGeneration':'1'}
 return {'account':a,'access':x,'device':s}
def as_manager(a): return {'account':copy.deepcopy(a['account']),'access':copy.deepcopy(a['access']),'signers':[copy.deepcopy(a['device'])]}
A=who('A',11,21);B=who('BB',12,22);C=who('CCC',13,23);X=who('requester',14,24,1)
for k in ['rosterPermissionId','rosterPermissionGeneration']: del X['device'][k]
scope_fields={'origin':'https://roster-review.example.invalid:443/','teamOrganizationId':'team-review','teamVaultId':'vault-review'}
def packet(kind,record,sigscalar=None,nonce=100):
 b={'head':head,'companion':companion,'receipt':receipt}[kind](record)
 p={'record':record,'hex':b.hex(),'commitment':commitment(kind,b)}
 if sigscalar is not None:
  p['signature']=independent_signature(domain('head-signature')+b,S(sigscalar),S(nonce))
 return p
def next_head(seq,prev,author,managers,sign):
 h={**scope_fields,'sequence':str(seq),'predecessorDigest':prev['commitment'] if prev else bytes(32).hex(),'rosterGeneration':str(seq*10),'operationId':'management-'+str(seq),'preAuthorityDigest':D('pre-'+str(seq)),'introductionEvidenceDigest':D('intro-'+str(seq)),'author':copy.deepcopy(author),'managers':copy.deepcopy(managers)}
 return packet('head',h,sign,100+seq)
def headref(h): return {'sequence':h['record']['sequence'],'rosterGeneration':h['record']['rosterGeneration'],'headDigest':h['commitment']}
def transition_r(h):
 r={**scope_fields,'kind':2,'operationId':h['record']['operationId'],'recordCommitment':h['commitment'],'head':headref(h),'receiptId':'receipt-'+h['record']['sequence'],'operationEvidenceDigest':h['record']['preAuthorityDigest'],'committedAuthorityDigest':D('committed-'+h['record']['sequence'])}
 return packet('receipt',r)
h1=next_head(1,None,A,[as_manager(A)],21)
h2=next_head(2,h1,A,[as_manager(B)],21)
h3=next_head(3,h2,B,[as_manager(C)],22)
h4=next_head(4,h3,C,[as_manager(C)],23)
c={**scope_fields,'kind':1,'operationId':'join-requester','challengeId':'join-challenge','challenge':D('challenge'),'operationEvidenceDigest':D('join-evidence'),'channelBindingDigest':D('channel'),'receiver':X,'grantor':B,'head':headref(h2),'consent':1}
pc=packet('companion',c)
pc['grantorSignature']=independent_signature(domain('companion-grantor-signature')+bytes.fromhex(pc['hex']),S(22),S(201))
pc['receiverSignature']=independent_signature(domain('companion-receiver-signature')+bytes.fromhex(pc['hex']),S(24),S(202))
r={**scope_fields,'kind':1,'operationId':c['operationId'],'recordCommitment':pc['commitment'],'head':c['head'],'receiptId':'join-receipt','operationEvidenceDigest':c['operationEvidenceDigest'],'committedAuthorityDigest':D('join-committed')}
fixture={'heads':[h1,h2,h3,h4],'transitionReceipts':[transition_r(x) for x in [h2,h3,h4]],'companion':pc,'admissionReceipt':packet('receipt',r)}
for h in fixture['heads']: verify(domain('head-signature')+bytes.fromhex(h['hex']),h['signature'],h['record']['author']['device']['signingPublicKey'])
verify(domain('companion-grantor-signature')+bytes.fromhex(pc['hex']),pc['grantorSignature'],B['device']['signingPublicKey'])
verify(domain('companion-receiver-signature')+bytes.fromhex(pc['hex']),pc['receiverSignature'],X['device']['signingPublicKey'])
pathlib.Path(__file__).with_name('manager-roster-python-v1-candidate.json').write_text(json.dumps(fixture,ensure_ascii=False,indent=2)+'\n')
print('Independent Python fixtures and P256 signatures generated:',[(len(bytes.fromhex(h['hex'])),h['commitment']) for h in fixture['heads']])
