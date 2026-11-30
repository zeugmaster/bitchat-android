#!/usr/bin/env python3
"""Regenerate synthetic v2 attestation vectors (requires Python cryptography).

All keys and identities are synthetic. Run from any directory; this also
updates a sibling iOS checkout when it exists. Both native suites must pass.
"""
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib, base64, json
now=datetime(2026,11,27,12,tzinfo=timezone.utc)
b64=lambda v:base64.b64encode(v).decode()
sha=lambda v:hashlib.sha256(v).digest()
def der(tag, data):
    if isinstance(tag,int): tag=bytes([tag])
    size=len(data)
    length=bytes([size]) if size<128 else bytes([128+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,'big')
    return tag+length+data
seq=lambda *v:der(0x30,b''.join(v))
sett=lambda *v:der(0x31,b''.join(v))
octet=lambda v:der(4,v)
def integer(n,tag=2):
    b=n.to_bytes(max(1,(n.bit_length()+7)//8),'big')
    if b[0]&128:b=b'\0'+b
    return der(tag,b)
def tagged(n,v):
    a=[n&127];n>>=7
    while n:a.insert(0,(n&127)|128);n>>=7
    return der(bytes([0xbf]+a),v)
def cbor(v):
    def head(t,n):
        if n<24:return bytes([t*32+n])
        if n<256:return bytes([t*32+24,n])
        if n<65536:return bytes([t*32+25])+n.to_bytes(2,'big')
        return bytes([t*32+26])+n.to_bytes(4,'big')
    if isinstance(v,int): return head(0,v) if v>=0 else head(1,-1-v)
    if isinstance(v,bytes):return head(2,len(v))+v
    if isinstance(v,str):return head(3,len(v.encode()))+v.encode()
    if isinstance(v,dict):return head(5,len(v))+b''.join(cbor(k)+cbor(x) for k,x in v.items())
rootkey=ec.derive_private_key(101,ec.SECP256R1());cakey=ec.derive_private_key(102,ec.SECP256R1());key=ec.derive_private_key(103,ec.SECP256R1());evilkey=ec.derive_private_key(104,ec.SECP256R1())
serial=1000
def cert(publickey,signkey,subject,issuer,ca=False,extension=None,before=None,after=None):
    global serial;serial+=1
    b=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject)])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,issuer)])).public_key(publickey).serial_number(serial).not_valid_before(before or now-timedelta(days=365)).not_valid_after(after or now+timedelta(days=365)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=None,decipher_only=None),True)
    if extension:b=b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(extension[0]),extension[1]),False)
    return b.sign(signkey,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
root=cert(rootkey.public_key(),rootkey,'Synthetic root','Synthetic root',True)
ca=cert(cakey.public_key(),rootkey,'Synthetic issuer','Synthetic root',True)
identity=bytes.fromhex('22'*32);receiver=bytes.fromhex('33'*32);nonce=bytes.fromhex('11'*32);pid='00'*16;token='cashuAtest'
challenge=sha(b'bitchat-cashu-attest-v2'+pid.encode()+nonce+identity+receiver)
digest=sha(b'bitchat-cashu-pay-v2'+challenge+sha(token.encode()))
signer=bytes.fromhex('44'*32);app='TESTTEAM.org.example.wallet';graphene=bytes.fromhex('55'*32)
keyoid='1.3.6.1.4.1.11129.2.1.17';appleoid='1.2.840.113635.100.8.2'
cases=[]
def payload(platform,chain,signkey=key,auth=None,assertion=None):
    signed=sha(assertion+digest) if assertion is not None else digest
    p={'v':2,'kind':'payment','id':pid,'token':token,'nonce':b64(nonce),'att':{'p':platform,'certs':list(map(b64,chain))},'sig':b64(signkey.sign(signed,ec.ECDSA(hashes.SHA256())))}
    if auth is not None:p['att']['authData']=b64(auth)
    if assertion is not None:p['sigAuthData']=b64(assertion)
    return p
def android(name,valid,boot=0,locked=True,bootkey=bytes.fromhex('66'*32),attlevel=1,keylevel=1,version=43,patch=202611,daypatch=20261105,package='com.bitchat.droid',signerdigest=signer,expired=False,extended=False,issuer_attestation=False,origin=0):
    appid=seq(sett(seq(octet(package.encode()),integer(version))),sett(octet(signerdigest)))
    rootoftrust=seq(octet(bootkey),der(1,b'\xff' if locked else b'\0'),integer(boot,10),octet(bytes(32)))
    hw=seq(tagged(702,integer(origin)),tagged(704,rootoftrust),tagged(705,integer(160000)),tagged(706,integer(patch)),tagged(718,integer(daypatch)),tagged(719,integer(daypatch)))
    desc=seq(integer(4),integer(attlevel,10),integer(4),integer(keylevel,10),octet(challenge),octet(b''),seq(tagged(709,octet(appid))),hw)
    leaf=cert(key.public_key(),cakey,'Synthetic app','Synthetic issuer',ca=issuer_attestation,extension=(keyoid,desc),after=now-timedelta(seconds=1) if expired else None)
    chain=[leaf,ca,root];signkey=key
    if extended:
        child=cert(evilkey.public_key(),key,'Forged app','Synthetic app',extension=(keyoid,desc))
        chain=[child]+chain;signkey=evilkey
    cases.append({'name':name,'valid':valid,'payload':payload('android',chain,signkey)})
android('stock',True)
android('graphene',True,boot=1,bootkey=graphene)
android('unknown_rom',False,boot=1)
android('unlocked',False,locked=False)
android('software_attestation',False,attlevel=0)
android('software_payment_key',False,keylevel=0)
android('imported_payment_key',False,origin=2)
android('unknown_security_level',False,attlevel=3)
android('oversized_security_level',False,attlevel=1 << 64)
android('outdated_app',False,version=42)
android('outdated_patch',False,patch=202501)
android('outdated_vendor',False,daypatch=20250101)
android('future_patch',False,patch=203001)
android('wrong_package',False,package='org.example.other')
android('wrong_signer',False,signerdigest=bytes(32))
android('expired_certificate',False,expired=True)
android('forged_child',False,extended=True)
android('forged_child_of_attested_ca',False,extended=True,issuer_attestation=True)
def apple(name,valid,development=False,counter=1,category=4,version='2',stale=False,missing=False,enrollment_counter=0,wrong_app=False,assertion_flags=0x81):
    public=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
    rp=sha((app if not wrong_app else 'TESTTEAM.org.example.other').encode())
    cose={1:2,3:-7,-1:1,-2:public[1:33],-3:public[33:]}
    ext={} if missing else {'apple_validation_category_01':category,'apple_bundle_version_01':version}
    auth=rp+b'\xc1'+enrollment_counter.to_bytes(4,'big')+(b'appattestdevelop' if development else b'appattest'+bytes(7))+b'\0\x20'+sha(public)+cbor(cose)+cbor(ext)
    assertion=rp+bytes([assertion_flags])+counter.to_bytes(4,'big')+cbor({} if missing else {'validationCategory':category,'bundleVersion':version})
    enonce=sha(auth+sha(b'bitchat-cashu-enroll-v2'+identity))
    before=now-timedelta(days=8) if stale else now-timedelta(hours=1)
    leaf=cert(key.public_key(),cakey,'Synthetic Apple app','Synthetic issuer',extension=(appleoid,seq(der(0xa1,octet(enonce)))),before=before,after=before+timedelta(minutes=5))
    cases.append({'name':name,'valid':valid,'payload':payload('ios',[leaf,ca],auth=auth,assertion=assertion)})
apple('apple_production',True)
apple('apple_testflight',True,category=2)
apple('apple_assertion_at_flag',True,assertion_flags=0xc1)
apple('apple_development',False,development=True)
apple('apple_developer_build',False,category=3)
apple('apple_outdated_version',False,version='1')
apple('apple_missing_release_metadata',False,missing=True)
apple('apple_zero_assertion_counter',False,counter=0)
apple('apple_nonzero_enrollment_counter',False,enrollment_counter=1)
apple('apple_stale_enrollment',False,stale=True)
apple('apple_wrong_app',False,wrong_app=True)
fixture={'now':int(now.timestamp()*1000),'root':b64(root),'rootHash':sha(root).hex(),'androidSigner':signer.hex(),'iosAppID':app,'grapheneKey':graphene.hex(),'sender':b64(identity),'receiver':b64(receiver),'challengeHash':challenge.hex(),'paymentHash':digest.hex(),'cases':cases}
repo = Path(__file__).resolve().parents[2]
outputs = [repo / 'app/src/test/resources/contracts/cashu-attestation-v2.json']
ios = repo.parent / 'bitchat' / 'bitchatTests'
if ios.is_dir(): outputs.append(ios / 'CashuFixtures/cashu-attestation-v2.json')
assert len(cases) == 29 and sum(case['valid'] for case in cases) == 5
for file in outputs:
    p=Path(file);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(fixture,indent=2)+'\n')
print('Wrote',len(cases),'synthetic shared verifier cases')
